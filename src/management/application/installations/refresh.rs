use super::super::authentication::{digest, now, timestamp, token};
use crate::management::error::Result;
use crate::management::persistence::storage_error;
use crate::management::{
    Core,
    authentication::{AuthError, AuthResult, EncryptionKey, ErrorKind, RefreshResponse},
    persistence::RefreshRotation,
};
use zeroize::Zeroizing;

/// The sealed part of a refresh response, replayed for a retried `request_id`.
#[derive(serde::Serialize, serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct Rotation {
    refresh_token: String,
    access_token: String,
    expires_at: String,
}

const ACCESS_TOKEN_LIFETIME_SECONDS: i64 = 7 * 86400;

fn validate_request_id(request_id: &str) -> AuthResult<()> {
    if request_id.is_empty() || request_id.len() > 200 {
        return Err(AuthError::new(
            ErrorKind::InvalidRequest,
            "request_id_invalid",
        ));
    }
    Ok(())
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
    ) -> AuthResult<RefreshResponse> {
        let authentication = self.authentication()?;
        validate_request_id(request_id)?;
        if refresh_token.is_empty() {
            return Err(AuthError::new(
                ErrorKind::Unauthenticated,
                "refresh_token_invalid",
            ));
        }
        let _hub = self.0.hub.lock().await;
        self.ensure_running()?;
        let at = now(self);
        let (installation_id, response) = self
            .0
            .store
            .rotate_refresh(&digest(refresh_token), request_id, at, |installation_id| {
                rotation(&authentication.key, installation_id, now(self))
            })
            .await?;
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
    let expires_at = at + ACCESS_TOKEN_LIFETIME_SECONDS;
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
