use super::{
    Store,
    entities::{access_token, installation, refresh_response},
    storage_error,
};
use crate::management::error::{Error, Result};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, IntoActiveModel, QueryFilter, Set};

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
        issue: impl FnOnce(&str) -> Result<RefreshRotation>,
    ) -> Result<(String, Vec<u8>)> {
        let tx = self.begin_write().await?;
        let current = installation::Entity::find()
            .filter(installation::Column::RefreshTokenHash.eq(token_hash.to_vec()))
            .one(&tx)
            .await
            .map_err(storage_error)?;
        let result = if let Some(current) = current {
            if current.revoked {
                return Err(Error::RefreshTokenInvalid);
            }
            let previous = refresh_response::Entity::find_by_id(&current.id)
                .one(&tx)
                .await
                .map_err(storage_error)?;
            if previous
                .as_ref()
                .is_some_and(|p| p.request_id == request_id)
            {
                return Err(Error::RequestIdReused);
            }
            let rotation = issue(&current.id)?;
            access_token::Entity::delete_many()
                .filter(access_token::Column::ExpiresAt.lte(at))
                .exec(&tx)
                .await
                .map_err(storage_error)?;
            access_token::ActiveModel {
                token_hash: Set(rotation.access_token_hash),
                installation_id: Set(current.id.clone()),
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
                installation_id: Set(id.clone()),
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
                .ok_or(Error::RefreshTokenInvalid)?;
            if cached.request_id != request_id {
                return Err(Error::RefreshTokenInvalid);
            }
            let installation = installation::Entity::find_by_id(&cached.installation_id)
                .one(&tx)
                .await
                .map_err(storage_error)?
                .ok_or(Error::RefreshTokenInvalid)?;
            if installation.revoked {
                return Err(Error::RefreshTokenInvalid);
            }
            (cached.installation_id, cached.response)
        };
        tx.commit().await.map_err(storage_error)?;
        Ok(result)
    }
}
