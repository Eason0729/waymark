//! SQLite persistence; connections remain private to this module.
mod authentication;
mod entities;
mod initialization;
mod mapping;
mod migrations;
mod records;
mod refresh;
use crate::management::domain::{installation::Installation, route::Route};
use crate::management::error::{Error, Result};
use crate::protocol::InstallationAccessToken;
pub(crate) use authentication::*;
use entities::{
    access_token, cloudflare_work, installation, installation_request, local_access_token,
    refresh_response, route, tunnel,
};
pub use records::AssignedTunnel;
pub(crate) use records::*;
pub(crate) use refresh::RefreshRotation;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectOptions, ConnectionTrait, Database, DatabaseConnection,
    DatabaseTransaction, DbErr, EntityTrait, IntoActiveModel, QueryFilter, QueryOrder, Set,
    SqliteTransactionMode, TransactionOptions, TransactionTrait, sea_query::OnConflict,
};
use sea_orm_migration::MigratorTrait;
use std::path::Path;
pub(crate) fn storage_error(cause: impl std::fmt::Display) -> Error {
    tracing::error!(error = %cause, "Core persistence operation failed");
    Error::StorageFailure
}
pub(crate) struct Store {
    db: DatabaseConnection,
}
/// Create the database file readable only by its owner, or verify an existing one is.
fn prepare_private_file(path: &Path) -> Result<()> {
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
        return Err(Error::StateFilePermissions);
    }
    Ok(())
}

impl Store {
    pub async fn open(path: Option<&Path>) -> Result<Self> {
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

    /// Read in one SQLite snapshot.
    pub(crate) async fn read(&self) -> Result<Tx> {
        Ok(Tx(self.db.begin().await.map_err(storage_error)?))
    }

    /// Begin a write that holds SQLite's write lock from its start, so what it reads stays
    /// current until it commits, also across processes sharing the database. It first removes
    /// expired rows.
    pub(crate) async fn write(&self, at: i64) -> Result<Tx> {
        let options = TransactionOptions {
            sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
            ..Default::default()
        };
        let tx = Tx(self
            .db
            .begin_with_options(options)
            .await
            .map_err(storage_error)?);
        tx.prune_expired(at).await?;
        Ok(tx)
    }
}

/// A SQLite transaction. Dropping it without `commit` rolls it back. The store has one
/// connection, so a task holds at most one `Tx` at a time.
pub(crate) struct Tx(DatabaseTransaction);

impl Tx {
    pub(crate) async fn commit(self) -> Result<()> {
        self.0.commit().await.map_err(storage_error)
    }

    pub(crate) async fn routes(&self) -> Result<Vec<Route>> {
        Ok(route::Entity::find()
            .all(&self.0)
            .await
            .map_err(storage_error)?
            .into_iter()
            .map(mapping::route)
            .collect())
    }

    pub(crate) async fn route(&self, id: &str) -> Result<Option<Route>> {
        Ok(route::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(storage_error)?
            .map(mapping::route))
    }

    pub(crate) async fn route_by_hostname(&self, hostname: &str) -> Result<Option<Route>> {
        Ok(route::Entity::find()
            .filter(route::Column::Hostname.eq(hostname))
            .one(&self.0)
            .await
            .map_err(storage_error)?
            .map(mapping::route))
    }

    pub(crate) async fn local_access_token(&self) -> Result<Option<InstallationAccessToken>> {
        Ok(local_access_token::Entity::find_by_id(1)
            .one(&self.0)
            .await
            .map_err(storage_error)?
            .map(|r| InstallationAccessToken {
                installation_id: r.installation_id,
                access_token: r.access_token,
                expires_at: None,
            }))
    }

    pub(crate) async fn initialize_local(
        &self,
        value: &Installation,
        secret: &str,
        hash: Vec<u8>,
        tunnel: Option<AssignedTunnel>,
    ) -> Result<()> {
        if let Some(tunnel) = &tunnel {
            save_tunnel(&self.0, tunnel).await.map_err(storage_error)?;
        }
        mapping::installation_active(value, Some(hash), tunnel)
            .insert(&self.0)
            .await
            .map_err(storage_error)?;
        local_access_token::ActiveModel {
            singleton: Set(1),
            installation_id: Set(value.id.clone()),
            access_token: Set(secret.to_owned()),
        }
        .insert(&self.0)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    pub(crate) async fn installation(&self, id: &str) -> Result<Option<Installation>> {
        installation::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(storage_error)?
            .map(mapping::installation)
            .transpose()
            .map_err(storage_error)
    }

    pub(crate) async fn installations(&self) -> Result<Vec<Installation>> {
        installation::Entity::find()
            .all(&self.0)
            .await
            .map_err(storage_error)?
            .into_iter()
            .map(|model| mapping::installation(model).map_err(storage_error))
            .collect()
    }

    pub(crate) async fn installation_by_access_token(
        &self,
        hash: &[u8],
    ) -> Result<Option<(Installation, Option<i64>)>> {
        if let Some(installation) = installation::Entity::find()
            .filter(installation::Column::AccessTokenHash.eq(hash.to_vec()))
            .one(&self.0)
            .await
            .map_err(storage_error)?
        {
            return Ok(Some((
                mapping::installation(installation).map_err(storage_error)?,
                None,
            )));
        }
        let Some(token) = access_token::Entity::find()
            .filter(access_token::Column::TokenHash.eq(hash.to_vec()))
            .one(&self.0)
            .await
            .map_err(storage_error)?
        else {
            return Ok(None);
        };
        let installation = self.installation(&token.installation_id).await?;
        Ok(installation.map(|installation| (installation, Some(token.expires_at))))
    }

    pub(crate) async fn revoke_installation(&self, id: &str) -> Result<()> {
        let mut value = installation::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(storage_error)?
            .ok_or_else(|| storage_error("installation missing during revocation"))?
            .into_active_model();
        value.revoked = Set(true);
        value.update(&self.0).await.map_err(storage_error)?;
        Ok(())
    }

    /// Whether an unexpired installation request has this ID.
    pub(crate) async fn has_installation_request(&self, id: &str, at: i64) -> Result<bool> {
        Ok(installation_request::Entity::find_by_id(id)
            .filter(installation_request::Column::ExpiresAt.gt(at))
            .one(&self.0)
            .await
            .map_err(storage_error)?
            .is_some())
    }

    /// Delete an installation with its tokens and installation request. Its tunnel stays
    /// in `tunnels`, unused, until Cloudflare deletes it.
    pub(crate) async fn delete_installation(&self, id: &str) -> Result<()> {
        access_token::Entity::delete_many()
            .filter(access_token::Column::InstallationId.eq(id))
            .exec(&self.0)
            .await
            .map_err(storage_error)?;
        refresh_response::Entity::delete_by_id(id)
            .exec(&self.0)
            .await
            .map_err(storage_error)?;
        installation_request::Entity::delete_by_id(id)
            .exec(&self.0)
            .await
            .map_err(storage_error)?;
        installation::Entity::delete_by_id(id)
            .exec(&self.0)
            .await
            .map_err(storage_error)?;
        Ok(())
    }

    /// Tunnels that neither an installation nor a route uses.
    pub(crate) async fn unused_tunnels(&self) -> Result<Vec<String>> {
        let tunnels = tunnel::Entity::find()
            .filter(unused_tunnels())
            .all(&self.0)
            .await
            .map_err(storage_error)?;
        Ok(tunnels.into_iter().map(|tunnel| tunnel.id).collect())
    }

    pub(crate) async fn tunnel_is_unused(&self, id: &str) -> Result<bool> {
        Ok(tunnel::Entity::find_by_id(id)
            .filter(unused_tunnels())
            .one(&self.0)
            .await
            .map_err(storage_error)?
            .is_some())
    }

    /// Forget a tunnel Cloudflare no longer has, unless an installation or route uses it.
    pub(crate) async fn forget_tunnel(&self, id: &str) -> Result<()> {
        tunnel::Entity::delete_by_id(id)
            .filter(unused_tunnels())
            .exec(&self.0)
            .await
            .map_err(storage_error)?;
        Ok(())
    }

    pub(crate) async fn tunnel(&self, installation_id: &str) -> Result<Option<AssignedTunnel>> {
        let Some(installation) = installation::Entity::find_by_id(installation_id)
            .one(&self.0)
            .await
            .map_err(storage_error)?
        else {
            return Ok(None);
        };
        mapping::tunnel_access(installation).map_err(storage_error)
    }

    /// Insert or replace a route.
    pub(crate) async fn save_route(&self, value: &Route) -> Result<()> {
        route::Entity::insert(mapping::route_active(value))
            .on_conflict(
                OnConflict::column(route::Column::Id)
                    .update_columns([
                        route::Column::Hostname,
                        route::Column::InstallationId,
                        route::Column::TunnelId,
                    ])
                    .to_owned(),
            )
            .exec_without_returning(&self.0)
            .await
            .map_err(storage_error)?;
        Ok(())
    }

    pub(crate) async fn delete_route(&self, id: &str) -> Result<()> {
        route::Entity::delete_by_id(id)
            .exec(&self.0)
            .await
            .map_err(storage_error)?;
        Ok(())
    }

    /// Queue publishing (or, with `delete`, removing) the hostname's DNS record for the tunnel.
    pub(crate) async fn queue_dns(
        &self,
        hostname: &str,
        tunnel_id: &str,
        delete: bool,
    ) -> Result<()> {
        cloudflare_work::ActiveModel {
            hostname: Set(hostname.to_owned()),
            tunnel_id: Set(tunnel_id.to_owned()),
            delete: Set(delete),
            ..Default::default()
        }
        .insert(&self.0)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    pub(crate) async fn cloudflare_work(&self) -> Result<Vec<CloudflareWork>> {
        Ok(cloudflare_work::Entity::find()
            .order_by_asc(cloudflare_work::Column::Id)
            .all(&self.0)
            .await
            .map_err(storage_error)?
            .into_iter()
            .map(|w| CloudflareWork {
                id: w.id,
                hostname: w.hostname,
                tunnel_id: w.tunnel_id,
                delete: w.delete,
            })
            .collect())
    }

    pub(crate) async fn finish_cloudflare_work(&self, id: i64) -> Result<()> {
        cloudflare_work::Entity::delete_by_id(id)
            .exec(&self.0)
            .await
            .map_err(storage_error)?;
        Ok(())
    }

    pub(crate) async fn assign_tunnel(&self, id: &str, access: &AssignedTunnel) -> Result<()> {
        save_tunnel(&self.0, access).await.map_err(storage_error)?;
        let installation = installation::Entity::find_by_id(id)
            .one(&self.0)
            .await
            .map_err(storage_error)?
            .ok_or_else(|| storage_error("installation missing"))?;
        let mut installation = installation.into_active_model();
        installation.tunnel_id = Set(Some(access.id.clone()));
        installation.connector_token = Set(Some(access.token.clone()));
        installation.update(&self.0).await.map_err(storage_error)?;
        Ok(())
    }

    pub(crate) async fn record_unused_tunnel(&self, tunnel: &AssignedTunnel) -> Result<()> {
        save_tunnel(&self.0, tunnel).await.map_err(storage_error)
    }
}

fn unused_tunnels() -> sea_orm::Condition {
    let installation_tunnels = sea_orm::sea_query::Query::select()
        .column(installation::Column::TunnelId)
        .from(installation::Entity)
        .and_where(installation::Column::TunnelId.is_not_null())
        .to_owned();
    let route_tunnels = sea_orm::sea_query::Query::select()
        .column(route::Column::TunnelId)
        .from(route::Entity)
        .to_owned();
    sea_orm::Condition::all()
        .add(tunnel::Column::Id.not_in_subquery(installation_tunnels))
        .add(tunnel::Column::Id.not_in_subquery(route_tunnels))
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
