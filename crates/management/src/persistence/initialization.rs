//! Authentication initialization: the bootstrap administrator and the encryption-key check.
use super::{
    Store,
    entities::{account_authentication, user},
    storage_error,
};
use crate::authentication::{AuthError, AuthResult};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DbBackend, EntityTrait, Set, Statement, TransactionTrait,
};

impl Store {
    pub(crate) async fn initialize_authentication(
        &self,
        hash: &str,
        check: &[u8],
        verify: impl FnOnce(&[u8]) -> AuthResult<()>,
    ) -> AuthResult<bool> {
        let tx = self.db.begin().await.map_err(storage_error)?;
        tx.execute_unprepared("UPDATE metadata SET value=value WHERE name='write_lock'")
            .await
            .map_err(storage_error)?;
        let existing = tx
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT sealed_check FROM authentication_configuration WHERE singleton=1"
                    .to_owned(),
            ))
            .await
            .map_err(storage_error)?;
        if let Some(row) = existing {
            let bytes: Vec<u8> = row.try_get("", "sealed_check").map_err(storage_error)?;
            verify(&bytes)?;
            tx.commit().await.map_err(storage_error)?;
            return Ok(false);
        }
        if !user::Entity::find()
            .all(&tx)
            .await
            .map_err(storage_error)?
            .is_empty()
        {
            return Err(AuthError::new(
                409,
                "authentication_requires_operator_setup",
            ));
        }
        let id = uuid::Uuid::new_v4().to_string();
        user::ActiveModel {
            id: Set(id.clone()),
            name: Set("admin".into()),
            admin: Set(true),
            enabled: Set(true),
        }
        .insert(&tx)
        .await
        .map_err(storage_error)?;
        account_authentication::ActiveModel {
            user_id: Set(id),
            password_hash: Set(hash.into()),
            revision: Set(1),
            configuration: Set(1),
            totp_secret: Set(None),
            totp_digits: Set(6),
            recovery_set: Set(None),
        }
        .insert(&tx)
        .await
        .map_err(storage_error)?;

        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO authentication_configuration(singleton,sealed_check) VALUES(1,?)",
            [check.to_vec().into()],
        ))
        .await
        .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok(true)
    }
}
