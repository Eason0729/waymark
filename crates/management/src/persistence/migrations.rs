//! SQLite schema. Entities define the tables; only constraints they cannot express are SQL.
use super::entities::*;
use sea_orm::{ConnectionTrait, DbBackend, DbErr, Schema};
use sea_orm_migration::prelude::*;
pub(super) struct Migrator;
#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![Box::new(Initial)]
    }
}

struct Initial;
impl MigrationName for Initial {
    fn name(&self) -> &str {
        "m20261110_000001_initial"
    }
}
#[async_trait::async_trait]
impl MigrationTrait for Initial {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let schema = Schema::new(DbBackend::Sqlite);
        macro_rules! create { ($($entity:path),* $(,)?) => {$(
            manager.create_table(schema.create_table_from_entity($entity).to_owned()).await?;
        )*}; }
        create!(
            metadata::Entity,
            user::Entity,
            tunnel::Entity,
            client::Entity,
            local_access_token::Entity,
            registration::Entity,
            registration_path::Entity,
            provider_work::Entity,
            account_authentication::Entity,
            browser_session::Entity,
            login_challenge::Entity,
            authentication_enrollment::Entity,
            recovery_code::Entity,
            accepted_totp_step::Entity,
            dashboard_mutation::Entity,
            installation_request::Entity,
            access_token::Entity,
            refresh_response::Entity,
            oauth_approval::Entity,
            oauth_consent::Entity,
            oauth_authorization_code::Entity,
            oauth_access_token::Entity,
        );
        let db = manager.get_connection();
        for sql in [
            "CREATE TABLE authentication_configuration(singleton INTEGER PRIMARY KEY CHECK(singleton=1), sealed_check BLOB NOT NULL)",
            "INSERT INTO metadata(name,value) VALUES('authentication_version',1)",
            "CREATE UNIQUE INDEX browser_session_token ON browser_sessions(token_hash)",
            "CREATE UNIQUE INDEX browser_session_dashboard_token ON browser_sessions(dashboard_token_hash)",
            "CREATE UNIQUE INDEX accepted_totp_once ON accepted_totp_steps(user_id,configuration_id)",
            "CREATE UNIQUE INDEX domain_hostname ON domains(hostname)",
            "CREATE UNIQUE INDEX oauth_active_approval ON oauth_approvals(user_id,client_id,service_address) WHERE revoked=0",
        ] {
            db.execute_unprepared(sql).await?;
        }
        Ok(())
    }
    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration("no destructive downgrade".into()))
    }
}
