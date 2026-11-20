use super::super::authentication::{digest, now, timestamp, token};
use crate::{
    Core,
    authentication::{AuthError, AuthResult, EncryptionKey},
    persistence::RefreshRotation,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const ACCESS_TOKEN_LIFETIME_SECONDS: i64 = 7 * 86400;

fn validate_request_id(request_id: &str) -> AuthResult<()> {
    if request_id.is_empty() || request_id.len() > 200 {
        return Err(AuthError::new(400, "request_id_invalid"));
    }
    Ok(())
}

fn refresh_context(client_id: &str) -> String {
    format!("interconnect_refresh:{client_id}")
}

impl Core {
    /// Rotate an installation's refresh token. A retry with the same `request_id` returns the
    /// same tokens. The response also issues the installation secret.
    pub async fn refresh_installation(
        &self,
        refresh_token: &str,
        request_id: &str,
    ) -> AuthResult<Value> {
        let authentication = self.authentication()?;
        validate_request_id(request_id)?;
        if refresh_token.is_empty() {
            return Err(AuthError::new(401, "refresh_token_invalid"));
        }
        let _hub = self.0.hub.lock().await;
        self.ensure_running()?;
        let at = now(self);
        let (client_id, response) = self
            .0
            .store
            .rotate_refresh(&digest(refresh_token), request_id, at, |client_id| {
                rotation(&authentication.key, client_id, now(self))
            })
            .await?;
        let bytes = authentication
            .key
            .unseal(&refresh_context(&client_id), &response)?;
        let mut response: Value =
            serde_json::from_slice(&bytes).map_err(|_| AuthError::unavailable())?;
        // Derived rather than sealed with the rotation, so a rotation saved before Core issued
        // installation secrets carries it too.
        response["installation_secret"] = authentication.key.installation_secret(&client_id).into();
        Ok(response)
    }
}

fn rotation(key: &EncryptionKey, client_id: &str, at: i64) -> AuthResult<RefreshRotation> {
    let refresh = Zeroizing::new(token());
    let access = Zeroizing::new(token());
    let expires_at = at + ACCESS_TOKEN_LIFETIME_SECONDS;
    let response = json!({
        "refresh_token": refresh.as_str(),
        "access_token": access.as_str(),
        "expires_at": timestamp(expires_at),
    });
    let encoded =
        Zeroizing::new(serde_json::to_vec(&response).map_err(|_| AuthError::unavailable())?);
    Ok(RefreshRotation {
        refresh_token_hash: digest(&refresh),
        access_token_hash: digest(&access),
        expires_at,
        response: key.seal(&refresh_context(client_id), &encoded)?,
    })
}
