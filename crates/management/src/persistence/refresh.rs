use super::{
    Store,
    entities::{access_token, client, refresh_response},
    storage_error,
};
use crate::authentication::{AuthError, AuthResult};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, IntoActiveModel, QueryFilter, Set,
    TransactionTrait,
};

pub(crate) struct RefreshRotation {
    pub refresh_token_hash: Vec<u8>,
    pub access_token_hash: Vec<u8>,
    pub expires_at: i64,
    pub response: Vec<u8>,
}
impl Store {
    pub(crate) async fn rotate_refresh(
        &self,
        token_hash: &[u8],
        request_id: &str,
        at: i64,
        issue: impl FnOnce(&str) -> AuthResult<RefreshRotation>,
    ) -> AuthResult<(String, Vec<u8>)> {
        let tx = self.db.begin().await.map_err(storage_error)?;
        tx.execute_unprepared(
            "UPDATE metadata SET value=value WHERE name='authentication_version'",
        )
        .await
        .map_err(storage_error)?;
        let invalid = || AuthError::new(401, "refresh_token_invalid");
        let current = client::Entity::find()
            .filter(client::Column::RefreshTokenHash.eq(token_hash.to_vec()))
            .one(&tx)
            .await
            .map_err(storage_error)?;
        let result = if let Some(current) = current {
            if current.revoked {
                return Err(invalid());
            }
            let previous = refresh_response::Entity::find_by_id(&current.id)
                .one(&tx)
                .await
                .map_err(storage_error)?;
            if previous
                .as_ref()
                .is_some_and(|p| p.request_id == request_id)
            {
                return Err(AuthError::new(409, "request_id_reused"));
            }
            let rotation = issue(&current.id)?;
            access_token::Entity::delete_many()
                .filter(access_token::Column::ExpiresAt.lte(at))
                .exec(&tx)
                .await
                .map_err(storage_error)?;
            access_token::ActiveModel {
                token_hash: Set(rotation.access_token_hash),
                client_id: Set(current.id.clone()),
                expires_at: Set(rotation.expires_at),
            }
            .insert(&tx)
            .await
            .map_err(storage_error)?;
            let id = current.id.clone();
            let mut model = current.into_active_model();
            model.refresh_token_hash = Set(Some(rotation.refresh_token_hash));
            model.update(&tx).await.map_err(storage_error)?;
            let model = refresh_response::ActiveModel {
                client_id: Set(id.clone()),
                token_hash: Set(token_hash.to_vec()),
                request_id: Set(request_id.to_owned()),
                response: Set(rotation.response.clone()),
            };
            if previous.is_some() {
                model.update(&tx).await.map_err(storage_error)?;
            } else {
                model.insert(&tx).await.map_err(storage_error)?;
            }
            (id, rotation.response)
        } else {
            let cached = refresh_response::Entity::find()
                .filter(refresh_response::Column::TokenHash.eq(token_hash.to_vec()))
                .one(&tx)
                .await
                .map_err(storage_error)?
                .ok_or_else(invalid)?;
            if cached.request_id != request_id {
                return Err(invalid());
            }
            let client = client::Entity::find_by_id(&cached.client_id)
                .one(&tx)
                .await
                .map_err(storage_error)?
                .ok_or_else(invalid)?;
            if client.revoked {
                return Err(invalid());
            }
            (cached.client_id, cached.response)
        };
        tx.commit().await.map_err(storage_error)?;
        Ok(result)
    }
}
