use super::super::authentication::{digest, timestamp, token};
use crate::management::error::{Error, Result};
use crate::management::persistence::storage_error;
use crate::management::{
    Core,
    authentication::EncryptionKey,
    domain::installation::{self, ACCESS_TOKEN_SECONDS},
    persistence::RefreshRotation,
};
use crate::protocol::installation::RefreshResponse;
use zeroize::Zeroizing;

/// The sealed part of a refresh response, replayed for a retried `request_id`.
#[derive(serde::Serialize, serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct Rotation {
    refresh_token: String,
    access_token: String,
    expires_at: String,
}

fn refresh_context(installation_id: &str) -> String {
    format!("interconnect_refresh:{installation_id}")
}

impl Core {
    /// Rotate an installation's refresh token. A retry with the same `request_id` returns the
    /// same tokens. The response also issues the installation secret.
    pub async fn refresh_installation(
        &self,
        refresh_token: &str,
        request_id: &str,
    ) -> Result<RefreshResponse> {
        let authentication = self.authentication()?;
        installation::check_request_id(request_id)?;
        if refresh_token.is_empty() {
            return Err(Error::RefreshTokenInvalid);
        }
        let write = self.write().await?;
        self.ensure_running()?;
        let (tx, at) = (&write.tx, write.at);
        let token_hash = digest(refresh_token);
        let (installation_id, response) =
            if let Some(current) = tx.installation_by_refresh_token(&token_hash).await? {
                let latest = tx.refresh_response(&current.id).await?;
                let latest_request_id = latest.as_ref().map(|latest| latest.request_id.as_str());
                installation::check_rotation(&current, latest_request_id, request_id)?;
                let rotation = rotation(&authentication.key, &current.id, at)?;
                let response = rotation.response.clone();
                tx.save_refresh_rotation(&current.id, &token_hash, request_id, rotation, at)
                    .await?;
                (current.id, response)
            } else {
                let cached = tx
                    .refresh_response_by_token(&token_hash)
                    .await?
                    .ok_or(Error::RefreshTokenInvalid)?;
                let installation = tx.installation(&cached.installation_id).await?;
                installation::check_replay(installation.as_ref(), &cached.request_id, request_id)?;
                (cached.installation_id, cached.response)
            };
        write.commit().await?;
        let bytes = authentication
            .key
            .unseal(&refresh_context(&installation_id), &response)?;
        let rotation: Rotation = serde_json::from_slice(&bytes).map_err(storage_error)?;
        // Derived rather than sealed with the rotation, so a rotation saved before Core issued
        // installation secrets carries it too.
        Ok(RefreshResponse {
            refresh_token: rotation.refresh_token.clone(),
            access_token: rotation.access_token.clone(),
            expires_at: rotation.expires_at.clone(),
            installation_secret: authentication.key.installation_secret(&installation_id),
        })
    }
}

fn rotation(key: &EncryptionKey, installation_id: &str, at: i64) -> Result<RefreshRotation> {
    let expires_at = at + ACCESS_TOKEN_SECONDS;
    let response = Rotation {
        refresh_token: token(),
        access_token: token(),
        expires_at: timestamp(expires_at),
    };
    let encoded = Zeroizing::new(serde_json::to_vec(&response).map_err(storage_error)?);
    Ok(RefreshRotation {
        refresh_token_hash: digest(&response.refresh_token),
        access_token_hash: digest(&response.access_token),
        expires_at,
        response: key.seal(&refresh_context(installation_id), &encoded)?,
    })
}
