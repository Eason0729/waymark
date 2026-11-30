use super::{
    CachedRefreshResponse, Tx,
    entities::{access_token, installation, refresh_response},
    mapping, storage_error,
};
use crate::management::domain::installation::Installation;
use crate::management::error::Result;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, IntoActiveModel, QueryFilter, Set,
    sea_query::OnConflict,
};

pub(crate) struct RefreshRotation {
    pub refresh_token_hash: Vec<u8>,
    pub access_token_hash: Vec<u8>,
    pub expires_at: i64,
    pub response: Vec<u8>,
}

fn cached(model: refresh_response::Model) -> CachedRefreshResponse {
    CachedRefreshResponse {
        installation_id: model.installation_id,
        request_id: model.request_id,
        response: model.response,
    }
}

impl Tx {
    /// The installation whose current refresh token has this digest.
    pub(crate) async fn installation_by_refresh_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<Installation>> {
        installation::Entity::find()
            .filter(installation::Column::RefreshTokenHash.eq(token_hash.to_vec()))
            .one(&self.0)
            .await
            .map_err(storage_error)?
            .map(mapping::installation)
            .transpose()
            .map_err(storage_error)
    }

    /// The cached response of the installation's latest refresh.
    pub(crate) async fn refresh_response(
        &self,
        installation_id: &str,
    ) -> Result<Option<CachedRefreshResponse>> {
        Ok(refresh_response::Entity::find_by_id(installation_id)
            .one(&self.0)
            .await
            .map_err(storage_error)?
            .map(cached))
    }

    /// The cached response of the refresh that rotated the refresh token with this digest.
    pub(crate) async fn refresh_response_by_token(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<CachedRefreshResponse>> {
        Ok(refresh_response::Entity::find()
            .filter(refresh_response::Column::TokenHash.eq(token_hash.to_vec()))
            .one(&self.0)
            .await
            .map_err(storage_error)?
            .map(cached))
    }

    /// Store a rotation: the new access token and refresh token, and the response cached for
    /// a retry. Expired access tokens are removed.
    pub(crate) async fn save_refresh_rotation(
        &self,
        installation_id: &str,
        token_hash: &[u8],
        request_id: &str,
        rotation: RefreshRotation,
        at: i64,
    ) -> Result<()> {
        let tx = &self.0;
        access_token::Entity::delete_many()
            .filter(access_token::Column::ExpiresAt.lte(at))
            .exec(tx)
            .await
            .map_err(storage_error)?;
        access_token::ActiveModel {
            token_hash: Set(rotation.access_token_hash),
            installation_id: Set(installation_id.to_owned()),
            expires_at: Set(rotation.expires_at),
        }
        .insert(tx)
        .await
        .map_err(storage_error)?;
        let mut installation = installation::Entity::find_by_id(installation_id)
            .one(tx)
            .await
            .map_err(storage_error)?
            .ok_or_else(|| storage_error("installation missing during refresh"))?
            .into_active_model();
        installation.refresh_token_hash = Set(Some(rotation.refresh_token_hash));
        installation.update(tx).await.map_err(storage_error)?;
        refresh_response::Entity::insert(refresh_response::ActiveModel {
            installation_id: Set(installation_id.to_owned()),
            token_hash: Set(token_hash.to_vec()),
            request_id: Set(request_id.to_owned()),
            response: Set(rotation.response),
        })
        .on_conflict(
            OnConflict::column(refresh_response::Column::InstallationId)
                .update_columns([
                    refresh_response::Column::TokenHash,
                    refresh_response::Column::RequestId,
                    refresh_response::Column::Response,
                ])
                .to_owned(),
        )
        .exec_without_returning(tx)
        .await
        .map_err(storage_error)?;
        Ok(())
    }
}
