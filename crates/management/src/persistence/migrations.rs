//! Ordered SQLite schema migrations.
use super::entities::*;
use sea_orm::{ConnectionTrait, DbBackend, DbErr, Schema, TransactionTrait};
use sea_orm_migration::prelude::*;
pub(super) struct Migrator;
#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(RelationalState),
            Box::new(Authentication),
            Box::new(Domains),
            Box::new(DomainColumns),
            Box::new(RouteCreation),
            Box::new(Installations),
            Box::new(InstallationNames),
            Box::new(RefreshTokens),
            Box::new(RouteActivity),
            Box::new(OAuthConsent),
            Box::new(OAuthAccessTokens),
            Box::new(DashboardTokens),
        ]
    }
}
struct RelationalState;
impl MigrationName for RelationalState {
    fn name(&self) -> &str {
        "m20261026_000001_relational_state"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for RelationalState {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.has_table("installations").await? {
            return Err(DbErr::Migration(
                "prototype database requires an explicit export before upgrade".into(),
            ));
        }
        let schema = Schema::new(DbBackend::Sqlite);
        macro_rules! create { ($($entity:path),*) => {$(manager.create_table(schema.create_table_from_entity($entity).if_not_exists().to_owned()).await?;)*}; }
        create!(
            metadata::Entity,
            user::Entity,
            tunnel::Entity,
            client::Entity,
            local_access_token::Entity
        );
        manager
            .get_connection()
            .execute_unprepared(
                "INSERT OR IGNORE INTO metadata(name,value) VALUES('authentication_version',1)",
            )
            .await?;
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration("no destructive downgrade".into()))
    }
}
struct Authentication;
impl MigrationName for Authentication {
    fn name(&self) -> &str {
        "m20261104_000002_authentication"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for Authentication {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let schema = Schema::new(DbBackend::Sqlite);
        manager.get_connection().execute_unprepared("CREATE TABLE authentication_configuration(singleton INTEGER PRIMARY KEY CHECK(singleton=1), sealed_check BLOB NOT NULL)").await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(account_authentication::Entity)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(browser_session::Entity)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(login_challenge::Entity)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(authentication_enrollment::Entity)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(recovery_code::Entity)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(accepted_totp_step::Entity)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(dashboard_mutation::Entity)
                    .to_owned(),
            )
            .await?;
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE UNIQUE INDEX browser_session_token ON browser_sessions(token_hash)",
            )
            .await?;
        manager.get_connection().execute_unprepared("CREATE UNIQUE INDEX accepted_totp_once ON accepted_totp_steps(user_id,configuration_id)").await?;
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "authentication has no automatic destructive downgrade".into(),
        ))
    }
}

struct Domains;
impl MigrationName for Domains {
    fn name(&self) -> &str {
        "m20261107_000003_domains"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for Domains {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        let schema = Schema::new(DbBackend::Sqlite);
        macro_rules! create { ($($entity:path),*) => {$(manager.create_table(schema.create_table_from_entity($entity).to_owned()).await?;)*}; }
        create!(
            registration::Entity,
            registration_path::Entity,
            provider_work::Entity
        );
        db.execute_unprepared("INSERT OR IGNORE INTO metadata(name,value) SELECT 'authentication_version',value FROM metadata WHERE name='authorization_revision'").await?;
        db.execute_unprepared("DELETE FROM metadata WHERE name='authorization_revision'")
            .await?;
        if !manager.has_column("login_challenges", "return_url").await? {
            db.execute_unprepared(
                "ALTER TABLE login_challenges ADD COLUMN return_url TEXT NOT NULL DEFAULT ''",
            )
            .await?;
        }
        db.execute_unprepared("CREATE UNIQUE INDEX domain_hostname ON domains(hostname)")
            .await?;
        if manager.has_table("domain_registrations").await? {
            // Migrate retained domains; activity always comes from the current Connect stream.
            db.execute_unprepared("INSERT INTO domains(id,hostname,client_id,tunnel_id) SELECT id,hostname,client_id,tunnel_id FROM domain_registrations WHERE state=1").await?;
            db.execute_unprepared("INSERT INTO domain_paths(registration_id,position,path) SELECT registration_id,position,path_prefix FROM published_routes WHERE registration_id IN (SELECT id FROM domains)").await?;
            db.execute_unprepared(r#"INSERT INTO dns_work(hostname,tunnel_id,"delete") SELECT hostname,tunnel_id,state=2 FROM domain_registrations"#).await?;
            // Old receipts encode a different API and cannot be retried through the current protocol.
            for table in [
                "request_mutations",
                "provider_operations",
                "published_routes",
                "domain_registrations",
            ] {
                db.execute_unprepared(&format!("DROP TABLE {table}"))
                    .await?;
            }
        }
        db.execute_unprepared("CREATE TABLE IF NOT EXISTS request_mutations(client_id TEXT NOT NULL,request_id TEXT NOT NULL,operation TEXT NOT NULL,input BLOB NOT NULL,registration_id TEXT NOT NULL,PRIMARY KEY(client_id,request_id),FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE RESTRICT ON UPDATE CASCADE)").await?;
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration("no destructive downgrade".into()))
    }
}

struct DomainColumns;
impl MigrationName for DomainColumns {
    fn name(&self) -> &str {
        "m20261107_000004_temporary_routes"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for DomainColumns {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        for column in [
            "owner_user_id",
            "preview_request_id",
            "expires_seconds",
            "expires_nanos",
        ] {
            if manager.has_column("domains", column).await? {
                db.execute_unprepared(&format!("ALTER TABLE domains DROP COLUMN {column}"))
                    .await?;
            }
        }
        db.execute_unprepared("DROP TABLE IF EXISTS reserved_preview_hosts")
            .await?;
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "domain columns have no automatic destructive downgrade".into(),
        ))
    }
}

struct RouteCreation;
impl MigrationName for RouteCreation {
    fn name(&self) -> &str {
        "m20261107_000005_route_creation"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for RouteCreation {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared("DROP TABLE IF EXISTS request_mutations")
            .await?;
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "route request history has been removed".into(),
        ))
    }
}

struct Installations;
impl MigrationName for Installations {
    fn name(&self) -> &str {
        "m20261108_000006_installations"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for Installations {
    fn use_transaction(&self) -> Option<bool> {
        Some(false)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        if !manager.has_column("clients", "refresh_token_hash").await? {
            // SQLite requires rebuilding this table to remove the old NOT NULL constraint.
            // Disable foreign keys before the transaction, preserving references to clients.
            db.execute_unprepared("PRAGMA foreign_keys=OFF").await?;
            let result = async {
                let tx = db.begin().await?;
                let schema = Schema::new(DbBackend::Sqlite);
                let mut create = schema.create_table_from_entity(client::Entity);
                create.table(Alias::new("clients_with_refresh"));
                tx.execute_unprepared(&create.to_string(SqliteQueryBuilder)).await?;
                let columns = "id,display_name,approved_seconds,approved_nanos,revoked,credential_hash,tunnel_id,connector_token,tunnel_expires_seconds,tunnel_expires_nanos";
                tx.execute_unprepared(&format!("INSERT INTO clients_with_refresh({columns}) SELECT {columns} FROM clients")).await?;
                tx.execute_unprepared("DROP TABLE clients").await?;
                tx.execute_unprepared("ALTER TABLE clients_with_refresh RENAME TO clients").await?;
                if !tx.query_all_raw(sea_orm::Statement::from_string(DbBackend::Sqlite, "PRAGMA foreign_key_check")).await?.is_empty() {
                    tx.rollback().await?;
                    return Err(DbErr::Migration("client migration violates a foreign key".into()));
                }
                tx.commit().await
            }.await;
            let restored = db.execute_unprepared("PRAGMA foreign_keys=ON").await;
            result?;
            restored?;
        }
        let schema = Schema::new(DbBackend::Sqlite);
        manager
            .create_table(
                schema
                    .create_table_from_entity(installation_request::Entity)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "installations have no automatic destructive downgrade".into(),
        ))
    }
}

struct InstallationNames;
impl MigrationName for InstallationNames {
    fn name(&self) -> &str {
        "m20261109_000007_installation_names"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for InstallationNames {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        if !manager.has_column("installation_requests", "name").await? {
            db.execute_unprepared("ALTER TABLE installation_requests ADD COLUMN name TEXT")
                .await?;
        }
        db.execute_unprepared("UPDATE installation_requests SET name=COALESCE((SELECT display_name FROM clients WHERE clients.id=installation_requests.id),id) WHERE approve=1 AND name IS NULL").await?;
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "installation names have no automatic destructive downgrade".into(),
        ))
    }
}

struct RefreshTokens;
impl MigrationName for RefreshTokens {
    fn name(&self) -> &str {
        "m20261109_000008_refresh_tokens"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for RefreshTokens {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let schema = Schema::new(DbBackend::Sqlite);
        manager
            .create_table(
                schema
                    .create_table_from_entity(access_token::Entity)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(refresh_response::Entity)
                    .to_owned(),
            )
            .await?;
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "refresh tokens have no automatic destructive downgrade".into(),
        ))
    }
}

struct RouteActivity;
impl MigrationName for RouteActivity {
    fn name(&self) -> &str {
        "m20261109_000009_route_activity"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for RouteActivity {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.has_column("domains", "temporary").await? {
            manager
                .get_connection()
                .execute_unprepared("ALTER TABLE domains DROP COLUMN temporary")
                .await?;
        }
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration("no destructive downgrade".into()))
    }
}

struct OAuthConsent;
impl MigrationName for OAuthConsent {
    fn name(&self) -> &str {
        "m20261110_000010_oauth_consent"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for OAuthConsent {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let schema = Schema::new(DbBackend::Sqlite);
        manager
            .create_table(
                schema
                    .create_table_from_entity(oauth_approval::Entity)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(oauth_consent::Entity)
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                schema
                    .create_table_from_entity(oauth_authorization_code::Entity)
                    .to_owned(),
            )
            .await?;
        manager.get_connection().execute_unprepared("CREATE UNIQUE INDEX oauth_active_approval ON oauth_approvals(user_id,client_id,service_address) WHERE revoked=0").await?;
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "OAuth consent has no destructive downgrade".into(),
        ))
    }
}

struct OAuthAccessTokens;
impl MigrationName for OAuthAccessTokens {
    fn name(&self) -> &str {
        "m20261110_000011_oauth_access_tokens"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for OAuthAccessTokens {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Older databases have pending codes without a consumed marker.
        if !manager
            .has_column("oauth_authorization_codes", "consumed")
            .await?
        {
            manager.get_connection().execute_unprepared("ALTER TABLE oauth_authorization_codes ADD COLUMN consumed BOOLEAN NOT NULL DEFAULT 0").await?;
        }
        let schema = Schema::new(DbBackend::Sqlite);
        manager
            .create_table(
                schema
                    .create_table_from_entity(oauth_access_token::Entity)
                    .to_owned(),
            )
            .await?;
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration("no destructive downgrade".into()))
    }
}

struct DashboardTokens;
impl MigrationName for DashboardTokens {
    fn name(&self) -> &str {
        "m20261110_000012_dashboard_tokens"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for DashboardTokens {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Older sessions get no dashboard token; their users sign in again for the dashboard.
        if !manager
            .has_column("browser_sessions", "dashboard_token_hash")
            .await?
        {
            manager.get_connection().execute_unprepared("ALTER TABLE browser_sessions ADD COLUMN dashboard_token_hash BLOB NOT NULL DEFAULT x''").await?;
        }
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration("no destructive downgrade".into()))
    }
}
