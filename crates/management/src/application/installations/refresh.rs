use super::super::authentication::{digest, now, sealed, timestamp, token, unsealed};
use crate::{
    Core,
    authentication::{AuthError, AuthResult},
    persistence::RefreshRotation,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

impl Core {
    pub async fn refresh_installation(
        &self,
        refresh_token: &str,
        request_id: &str,
    ) -> AuthResult<Value> {
        let auth = self.authentication()?;
        if request_id.is_empty() || request_id.len() > 200 {
            return Err(AuthError::new(400, "request_id_invalid"));
        }
        if refresh_token.is_empty() {
            return Err(AuthError::new(401, "refresh_token_invalid"));
        }
        let _guard = self.0.state.lock().await;
        self.ensure_running()?;
        let at = now(self);
        let (client_id, response) = self.0.store.rotate_refresh(&digest(refresh_token),request_id,at,|client_id| {
            let refresh = Zeroizing::new(token());
            let access = Zeroizing::new(token());
            let expires_at = now(self) + 7 * 86400;
            let value = json!({"refresh_token":refresh.as_str(),"access_token":access.as_str(),"expires_at":timestamp(expires_at)});
            let encoded = Zeroizing::new(serde_json::to_vec(&value).map_err(|_| AuthError::unavailable())?);
            Ok(RefreshRotation { refresh_token_hash:digest(&refresh), access_token_hash:digest(&access), expires_at, response:sealed(&auth.config,&format!("interconnect_refresh:{client_id}"),&encoded)? })
        }).await?;
        let bytes = unsealed(
            &auth.config,
            &format!("interconnect_refresh:{client_id}"),
            &response,
        )?;
        serde_json::from_slice(&bytes).map_err(|_| AuthError::unavailable())
    }
}
