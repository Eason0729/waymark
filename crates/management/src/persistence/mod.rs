//! SQLite persistence; connections remain private to this module.
mod authentication;
mod entities;
mod initialization;
mod mapping;
mod migrations;
mod records;
mod refresh;
pub(crate) use authentication::*;
use entities::{
    access_token, client, installation_request, local_access_token, provider_work,
    refresh_response, registration, tunnel, user,
};
pub use records::AssignedTunnel;
pub(crate) use records::*;
pub(crate) use refresh::RefreshRotation;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectOptions, ConnectionTrait, Database, DatabaseConnection,
    DbErr, EntityTrait, IntoActiveModel, QueryFilter, QueryOrder, Set, TransactionTrait,
    sea_query::OnConflict,
};
use sea_orm_migration::MigratorTrait;
use std::path::Path;
use waymark_protocol::{ErrorCode, InstallationAccessToken, OperationError};
pub(crate) fn storage_error(cause: impl std::fmt::Display) -> OperationError {
    tracing::error!(error = %cause, "Core persistence operation failed");
    OperationError::new(ErrorCode::Internal, "storage_failure")
}
pub(crate) struct Store {
    db: DatabaseConnection,
}
/// What Core loads into its Interconnect hub at startup.
pub(crate) struct StartupRecords {
    pub registrations: Vec<Registration>,
}
/// Create the database file readable only by its owner, or verify an existing one is.
fn prepare_private_file(path: &Path) -> Result<(), OperationError> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let created = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path);
    match created {
        Ok(_) => return Ok(()),
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(storage_error(error));
        }
        Err(_) => (),
    }
    let metadata = std::fs::symlink_metadata(path).map_err(storage_error)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(OperationError::new(
            ErrorCode::FailedPrecondition,
            "state_file_permissions",
        ));
    }
    Ok(())
}

impl Store {
    pub async fn open(path: Option<&Path>) -> Result<Self, OperationError> {
        if let Some(path) = path {
            prepare_private_file(path)?;
        }
        let path = path.map(Path::to_path_buf);
        let mut options = ConnectOptions::new("sqlite::memory:");
        options
            .max_connections(1)
            .min_connections(1)
            // The only connection is never recycled: replacing it would discard an in-memory
            // database.
            .max_lifetime(None)
            .idle_timeout(None)
            .sqlx_logging(false)
            .map_sqlx_sqlite_opts(move |mut sqlite| {
                if let Some(path) = &path {
                    sqlite = sqlite.filename(path).in_memory(false);
                }
                sqlite
                    .foreign_keys(true)
                    .pragma("journal_mode", "WAL")
                    .pragma("synchronous", "FULL")
            });
        let db = Database::connect(options).await.map_err(storage_error)?;
        migrations::Migrator::up(&db, None)
            .await
            .map_err(storage_error)?;
        Ok(Self { db })
    }

    pub async fn load_startup_records(&self) -> Result<StartupRecords, OperationError> {
        let registrations = registration::Entity::find()
            .all(&self.db)
            .await
            .map_err(storage_error)?
            .into_iter()
            .map(mapping::registration)
            .collect();
        Ok(StartupRecords { registrations })
    }
    pub async fn local_access_token(
        &self,
    ) -> Result<Option<InstallationAccessToken>, OperationError> {
        Ok(local_access_token::Entity::find_by_id(1)
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .map(|r| InstallationAccessToken {
                client_id: r.client_id,
                access_token: r.access_token,
                expires_at: None,
            }))
    }

    pub async fn initialize_local(
        &self,
        value: &Installation,
        secret: &str,
        hash: Vec<u8>,
        tunnel: Option<AssignedTunnel>,
    ) -> Result<(), OperationError> {
        let tx = self.db.begin().await.map_err(storage_error)?;
        if let Some(tunnel) = &tunnel {
            save_tunnel(&tx, tunnel).await.map_err(storage_error)?;
        }
        mapping::client_active(value, Some(hash), tunnel)
            .insert(&tx)
            .await
            .map_err(storage_error)?;
        local_access_token::ActiveModel {
            singleton: Set(1),
            client_id: Set(value.client_id.clone()),
            access_token: Set(secret.to_owned()),
        }
        .insert(&tx)
        .await
        .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)
    }

    pub async fn client(&self, id: &str) -> Result<Option<Installation>, OperationError> {
        client::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .map(mapping::client)
            .transpose()
            .map_err(storage_error)
    }

    pub async fn client_by_access_token(
        &self,
        hash: &[u8],
        at: i64,
    ) -> Result<Option<(Installation, Option<i64>)>, OperationError> {
        if let Some(client) = client::Entity::find()
            .filter(client::Column::AccessTokenHash.eq(hash.to_vec()))
            .one(&self.db)
            .await
            .map_err(storage_error)?
        {
            return Ok(Some((
                mapping::client(client).map_err(storage_error)?,
                None,
            )));
        }
        let Some(token) = entities::access_token::Entity::find()
            .filter(entities::access_token::Column::TokenHash.eq(hash.to_vec()))
            .filter(entities::access_token::Column::ExpiresAt.gt(at))
            .one(&self.db)
            .await
            .map_err(storage_error)?
        else {
            return Ok(None);
        };
        let client = self.client(&token.client_id).await?;
        Ok(client.map(|client| (client, Some(token.expires_at))))
    }

    pub async fn revoke_client(&self, id: &str) -> Result<(), OperationError> {
        let tx = self.db.begin().await.map_err(storage_error)?;
        let mut value = client::Entity::find_by_id(id)
            .one(&tx)
            .await
            .map_err(storage_error)?
            .ok_or_else(|| storage_error("client missing during revocation"))?
            .into_active_model();
        value.revoked = Set(true);
        value.update(&tx).await.map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)
    }

    /// Whether an unexpired installation request has this ID.
    pub async fn has_installation_request(
        &self,
        id: &str,
        at: i64,
    ) -> Result<bool, OperationError> {
        Ok(installation_request::Entity::find_by_id(id)
            .filter(installation_request::Column::ExpiresAt.gt(at))
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .is_some())
    }

    /// Delete an installed client with its tokens and installation request. Its tunnel stays
    /// in `tunnels`, unused, until Cloudflare deletes it.
    // The caller holds the hub lock through the activity and route checks and this transaction.
    pub async fn delete_client(&self, id: &str) -> Result<(), OperationError> {
        let tx = self.db.begin().await.map_err(storage_error)?;
        tx.execute_unprepared("UPDATE metadata SET value=value WHERE name='write_lock'")
            .await
            .map_err(storage_error)?;
        access_token::Entity::delete_many()
            .filter(access_token::Column::ClientId.eq(id))
            .exec(&tx)
            .await
            .map_err(storage_error)?;
        refresh_response::Entity::delete_by_id(id)
            .exec(&tx)
            .await
            .map_err(storage_error)?;
        installation_request::Entity::delete_by_id(id)
            .exec(&tx)
            .await
            .map_err(storage_error)?;
        client::Entity::delete_by_id(id)
            .exec(&tx)
            .await
            .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)
    }

    /// Tunnels that neither an installation nor a route uses.
    pub async fn unused_tunnels(&self) -> Result<Vec<String>, OperationError> {
        let tunnels = tunnel::Entity::find()
            .all(&self.db)
            .await
            .map_err(storage_error)?;
        let clients = client::Entity::find()
            .all(&self.db)
            .await
            .map_err(storage_error)?;
        let routes = registration::Entity::find()
            .all(&self.db)
            .await
            .map_err(storage_error)?;
        let used: std::collections::HashSet<_> = clients
            .into_iter()
            .filter_map(|client| client.tunnel_id)
            .chain(routes.into_iter().map(|route| route.tunnel_id))
            .collect();
        Ok(tunnels
            .into_iter()
            .map(|tunnel| tunnel.id)
            .filter(|id| !used.contains(id))
            .collect())
    }

    /// Forget a tunnel Cloudflare no longer has, unless an installation uses it.
    pub async fn forget_tunnel(&self, id: &str) -> Result<(), OperationError> {
        let used = sea_orm::sea_query::Query::select()
            .column(client::Column::TunnelId)
            .from(client::Entity)
            .and_where(client::Column::TunnelId.is_not_null())
            .to_owned();
        tunnel::Entity::delete_many()
            .filter(tunnel::Column::Id.eq(id))
            .filter(tunnel::Column::Id.not_in_subquery(used))
            .exec(&self.db)
            .await
            .map_err(storage_error)?;
        Ok(())
    }

    pub async fn tunnel(&self, client_id: &str) -> Result<Option<AssignedTunnel>, OperationError> {
        let Some(client) = client::Entity::find_by_id(client_id)
            .one(&self.db)
            .await
            .map_err(storage_error)?
        else {
            return Ok(None);
        };
        mapping::tunnel_access(client).map_err(storage_error)
    }

    /// Whether `id` names an enabled administrator.
    pub async fn is_administrator(&self, id: &str) -> Result<bool, OperationError> {
        Ok(user::Entity::find_by_id(id)
            .filter(user::Column::Enabled.eq(true))
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .is_some_and(|user| user.admin))
    }

    /// Save a route and queue its DNS record when it is new or moved to another tunnel.
    pub async fn commit_route(
        &self,
        registration: &Registration,
        tunnel_changed: bool,
    ) -> Result<(), OperationError> {
        let tx = self.db.begin().await.map_err(storage_error)?;
        let r = registration;
        let model = registration::ActiveModel {
            id: Set(r.id.clone()),
            hostname: Set(r.hostname.clone()),
            client_id: Set(r.client_id.clone()),
            tunnel_id: Set(registration.tunnel_id.clone()),
        };
        let exists = registration::Entity::find_by_id(&r.id)
            .one(&tx)
            .await
            .map_err(storage_error)?
            .is_some();
        if exists {
            model.update(&tx).await.map_err(storage_error)?;
        } else {
            model.insert(&tx).await.map_err(storage_error)?;
        }
        if !exists || tunnel_changed {
            provider_work::ActiveModel {
                hostname: Set(r.hostname.clone()),
                tunnel_id: Set(registration.tunnel_id.clone()),
                delete: Set(false),
                ..Default::default()
            }
            .insert(&tx)
            .await
            .map_err(storage_error)?;
        }
        tx.commit().await.map_err(storage_error)
    }
    // The caller holds the ordered runtime lock through the final activity check and this transaction.
    pub async fn delete_route(&self, registration: &Registration) -> Result<(), OperationError> {
        let tx = self.db.begin().await.map_err(storage_error)?;
        tx.execute_unprepared("UPDATE metadata SET value=value WHERE name='write_lock'")
            .await
            .map_err(storage_error)?;
        registration::Entity::delete_by_id(&registration.id)
            .exec(&tx)
            .await
            .map_err(storage_error)?;
        provider_work::ActiveModel {
            hostname: Set(registration.hostname.clone()),
            tunnel_id: Set(registration.tunnel_id.clone()),
            delete: Set(true),
            ..Default::default()
        }
        .insert(&tx)
        .await
        .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)
    }
    pub async fn provider_work(&self) -> Result<Vec<ProviderWork>, OperationError> {
        Ok(provider_work::Entity::find()
            .order_by_asc(provider_work::Column::Id)
            .all(&self.db)
            .await
            .map_err(storage_error)?
            .into_iter()
            .map(|w| ProviderWork {
                id: w.id,
                hostname: w.hostname,
                tunnel_id: w.tunnel_id,
                delete: w.delete,
            })
            .collect())
    }
    pub async fn finish_provider_work(&self, id: i64) -> Result<(), OperationError> {
        provider_work::Entity::delete_by_id(id)
            .exec(&self.db)
            .await
            .map_err(storage_error)?;
        Ok(())
    }
    pub async fn assign_tunnel(
        &self,
        id: &str,
        access: &AssignedTunnel,
    ) -> Result<(), OperationError> {
        let tx = self.db.begin().await.map_err(storage_error)?;
        save_tunnel(&tx, access).await.map_err(storage_error)?;
        let c = client::Entity::find_by_id(id)
            .one(&tx)
            .await
            .map_err(storage_error)?
            .ok_or_else(|| storage_error("installation missing"))?;
        if c.revoked {
            return Err(OperationError::new(
                ErrorCode::Unauthenticated,
                "installation_revoked",
            ));
        }
        let mut c = c.into_active_model();
        c.tunnel_id = Set(Some(access.id.clone()));
        c.connector_token = Set(Some(access.token.clone()));
        c.update(&tx).await.map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)
    }
}
async fn save_tunnel<C: ConnectionTrait>(db: &C, value: &AssignedTunnel) -> Result<(), DbErr> {
    tunnel::Entity::insert(mapping::tunnel_active(value))
        .on_conflict(
            OnConflict::column(tunnel::Column::Id)
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(db)
        .await?;
    Ok(())
}
