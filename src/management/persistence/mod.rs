//! SQLite persistence; connections remain private to this module.
mod authentication;
mod entities;
mod initialization;
mod mapping;
mod migrations;
mod records;
mod refresh;
use crate::management::error::{Error, Result};
use crate::protocol::InstallationAccessToken;
pub(crate) use authentication::*;
use entities::{
    access_token, cloudflare_work, installation, installation_request, local_access_token,
    refresh_response, route, tunnel, user,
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
/// What Core loads into its Interconnect hub at startup.
pub(crate) struct StartupRecords {
    pub routes: Vec<RouteRecord>,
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
    /// A transaction that holds SQLite's write lock from its start, so what it reads stays
    /// current until it commits, also across processes sharing the database.
    pub(crate) async fn begin_write(&self) -> Result<DatabaseTransaction> {
        let options = TransactionOptions {
            sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
            ..Default::default()
        };
        self.db
            .begin_with_options(options)
            .await
            .map_err(storage_error)
    }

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
}

impl Store {
    pub async fn load_startup_records(&self) -> Result<StartupRecords> {
        let routes = route::Entity::find()
            .all(&self.db)
            .await
            .map_err(storage_error)?
            .into_iter()
            .map(mapping::route)
            .collect();
        Ok(StartupRecords { routes })
    }
    pub async fn local_access_token(&self) -> Result<Option<InstallationAccessToken>> {
        Ok(local_access_token::Entity::find_by_id(1)
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .map(|r| InstallationAccessToken {
                installation_id: r.installation_id,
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
    ) -> Result<()> {
        let tx = self.begin_write().await?;
        if let Some(tunnel) = &tunnel {
            save_tunnel(&tx, tunnel).await.map_err(storage_error)?;
        }
        mapping::installation_active(value, Some(hash), tunnel)
            .insert(&tx)
            .await
            .map_err(storage_error)?;
        local_access_token::ActiveModel {
            singleton: Set(1),
            installation_id: Set(value.id.clone()),
            access_token: Set(secret.to_owned()),
        }
        .insert(&tx)
        .await
        .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)
    }

    pub async fn installation(&self, id: &str) -> Result<Option<Installation>> {
        installation::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .map(mapping::installation)
            .transpose()
            .map_err(storage_error)
    }

    pub async fn installation_by_access_token(
        &self,
        hash: &[u8],
    ) -> Result<Option<(Installation, Option<i64>)>> {
        if let Some(installation) = installation::Entity::find()
            .filter(installation::Column::AccessTokenHash.eq(hash.to_vec()))
            .one(&self.db)
            .await
            .map_err(storage_error)?
        {
            return Ok(Some((
                mapping::installation(installation).map_err(storage_error)?,
                None,
            )));
        }
        let Some(token) = entities::access_token::Entity::find()
            .filter(entities::access_token::Column::TokenHash.eq(hash.to_vec()))
            .one(&self.db)
            .await
            .map_err(storage_error)?
        else {
            return Ok(None);
        };
        let installation = self.installation(&token.installation_id).await?;
        Ok(installation.map(|installation| (installation, Some(token.expires_at))))
    }

    pub async fn revoke_installation(&self, id: &str) -> Result<()> {
        let tx = self.begin_write().await?;
        let mut value = installation::Entity::find_by_id(id)
            .one(&tx)
            .await
            .map_err(storage_error)?
            .ok_or_else(|| storage_error("installation missing during revocation"))?
            .into_active_model();
        value.revoked = Set(true);
        value.update(&tx).await.map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)
    }

    /// Whether an unexpired installation request has this ID.
    pub async fn has_installation_request(&self, id: &str, at: i64) -> Result<bool> {
        Ok(installation_request::Entity::find_by_id(id)
            .filter(installation_request::Column::ExpiresAt.gt(at))
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .is_some())
    }

    /// Delete an installation with its tokens and installation request. Its tunnel stays
    /// in `tunnels`, unused, until Cloudflare deletes it.
    // The caller holds the hub lock through the activity and route checks and this transaction.
    pub async fn delete_installation(&self, id: &str) -> Result<()> {
        let tx = self.begin_write().await?;
        access_token::Entity::delete_many()
            .filter(access_token::Column::InstallationId.eq(id))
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
        installation::Entity::delete_by_id(id)
            .exec(&tx)
            .await
            .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)
    }

    /// Tunnels that neither an installation nor a route uses.
    pub async fn unused_tunnels(&self) -> Result<Vec<String>> {
        let tunnels = tunnel::Entity::find()
            .filter(unused_tunnels())
            .all(&self.db)
            .await
            .map_err(storage_error)?;
        Ok(tunnels.into_iter().map(|tunnel| tunnel.id).collect())
    }

    pub async fn tunnel_is_unused(&self, id: &str) -> Result<bool> {
        Ok(tunnel::Entity::find_by_id(id)
            .filter(unused_tunnels())
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .is_some())
    }

    /// Forget a tunnel Cloudflare no longer has, unless an installation or route uses it.
    pub async fn forget_tunnel(&self, id: &str) -> Result<()> {
        tunnel::Entity::delete_by_id(id)
            .filter(unused_tunnels())
            .exec(&self.db)
            .await
            .map_err(storage_error)?;
        Ok(())
    }

    pub async fn tunnel(&self, installation_id: &str) -> Result<Option<AssignedTunnel>> {
        let Some(installation) = installation::Entity::find_by_id(installation_id)
            .one(&self.db)
            .await
            .map_err(storage_error)?
        else {
            return Ok(None);
        };
        mapping::tunnel_access(installation).map_err(storage_error)
    }

    /// Whether `id` names an enabled administrator.
    pub async fn is_administrator(&self, id: &str) -> Result<bool> {
        Ok(user::Entity::find_by_id(id)
            .filter(user::Column::Enabled.eq(true))
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .is_some_and(|user| user.admin))
    }

    /// Save a route and queue its DNS record when it is new or moved to another tunnel.
    pub async fn commit_route(&self, route: &RouteRecord, tunnel_changed: bool) -> Result<()> {
        let tx = self.begin_write().await?;
        let model = route::ActiveModel {
            id: Set(route.id.clone()),
            hostname: Set(route.hostname.clone()),
            installation_id: Set(route.installation_id.clone()),
            tunnel_id: Set(route.tunnel_id.clone()),
        };
        let exists = route::Entity::find_by_id(&route.id)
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
            cloudflare_work::ActiveModel {
                hostname: Set(route.hostname.clone()),
                tunnel_id: Set(route.tunnel_id.clone()),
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
    pub async fn delete_route(&self, route: &RouteRecord) -> Result<()> {
        let tx = self.begin_write().await?;
        route::Entity::delete_by_id(&route.id)
            .exec(&tx)
            .await
            .map_err(storage_error)?;
        cloudflare_work::ActiveModel {
            hostname: Set(route.hostname.clone()),
            tunnel_id: Set(route.tunnel_id.clone()),
            delete: Set(true),
            ..Default::default()
        }
        .insert(&tx)
        .await
        .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)
    }
    pub async fn cloudflare_work(&self) -> Result<Vec<CloudflareWork>> {
        Ok(cloudflare_work::Entity::find()
            .order_by_asc(cloudflare_work::Column::Id)
            .all(&self.db)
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
    pub async fn finish_cloudflare_work(&self, id: i64) -> Result<()> {
        cloudflare_work::Entity::delete_by_id(id)
            .exec(&self.db)
            .await
            .map_err(storage_error)?;
        Ok(())
    }
    pub async fn assign_tunnel(&self, id: &str, access: &AssignedTunnel) -> Result<()> {
        let tx = self.begin_write().await?;
        save_tunnel(&tx, access).await.map_err(storage_error)?;
        let installation = installation::Entity::find_by_id(id)
            .one(&tx)
            .await
            .map_err(storage_error)?
            .ok_or_else(|| storage_error("installation missing"))?;
        if installation.revoked {
            return Err(Error::AccessTokenRevoked);
        }
        let mut installation = installation.into_active_model();
        installation.tunnel_id = Set(Some(access.id.clone()));
        installation.connector_token = Set(Some(access.token.clone()));
        installation.update(&tx).await.map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)
    }

    pub async fn record_unused_tunnel(&self, tunnel: &AssignedTunnel) -> Result<()> {
        save_tunnel(&self.db, tunnel).await.map_err(storage_error)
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
