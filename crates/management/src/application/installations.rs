//! Installation initialization, access token checks and revocation use cases.
mod approval;
mod refresh;
use super::{error, new_id};
use crate::Core;
use crate::{InstallationAccessToken, persistence::Installation};
use sha2::{Digest, Sha256};
use waymark_protocol::{AuthenticatedConnection, CallContext, ErrorCode, OperationError};

impl Core {
    /// Used by Core initialization, not exposed as a remotely callable operation.
    /// Restart reuses the original access token, including its revoked status.
    pub async fn bootstrap_local(
        &self,
        name: &str,
        tunnel: Option<crate::AssignedTunnel>,
    ) -> Result<InstallationAccessToken, OperationError> {
        let _hub = self.0.hub.lock().await;
        self.ensure_running()?;
        if let Some(access_token) = self.0.store.local_access_token().await? {
            return Ok(access_token);
        }
        let secret = format!("wm_{}_{}", new_id(), new_id());
        let client = Installation {
            client_id: new_id(),
            display_name: name.to_owned(),
            approved_at: Some(self.0.now()),
            revoked: false,
        };
        self.0
            .store
            .initialize_local(
                &client,
                &secret,
                Sha256::digest(secret.as_bytes()).to_vec(),
                tunnel,
            )
            .await?;
        Ok(InstallationAccessToken {
            client_id: client.client_id,
            access_token: secret,
            expires_at: None,
        })
    }

    /// The acting user ID must originate from an authenticated central session.
    pub async fn revoke_installation(
        &self,
        acting_user_id: &str,
        client_id: &str,
    ) -> Result<(), OperationError> {
        let hub = self.0.hub.lock().await;
        self.require_admin(acting_user_id).await?;
        let client = self
            .0
            .store
            .client(client_id)
            .await?
            .ok_or_else(|| error(ErrorCode::NotFound, "installation_unknown"))?;
        if client.revoked {
            return Ok(());
        }
        self.0.store.revoke_client(client_id).await?;
        tracing::info!(client_id, "Installation revoked");
        self.close_connections(client_id);
        if let Some(session) = hub.sessions.get(client_id) {
            session.stop(error(ErrorCode::Unauthenticated, "access_token_revoked"));
        }
        Ok(())
    }

    /// Delete an installed client only after three continuous seconds disconnected, without
    /// waiting in the request. Its routes must be deleted first, and Core's own is kept. The
    /// provider runner then deletes its tunnel at Cloudflare.
    pub async fn delete_installation(
        &self,
        acting_user_id: &str,
        client_id: &str,
    ) -> Result<(), OperationError> {
        let mut hub = self.0.hub.lock().await;
        self.require_admin(acting_user_id).await?;
        if self.0.store.client(client_id).await?.is_none() {
            let at = super::authentication::now(self);
            return Err(
                if self.0.store.has_installation_request(client_id, at).await? {
                    error(ErrorCode::FailedPrecondition, "installation_not_installed")
                } else {
                    error(ErrorCode::NotFound, "installation_unknown")
                },
            );
        }
        let core_client = self.0.store.local_access_token().await?;
        let refusal = if core_client.is_some_and(|core| core.client_id == client_id) {
            Some("installation_used_by_core")
        } else if hub.is_connected(client_id) {
            Some("installation_connected")
        } else if hub.recently_connected(client_id) {
            Some("installation_recently_connected")
        } else if hub.registrations.values().any(|r| r.client_id == client_id) {
            Some("installation_has_routes")
        } else {
            None
        };
        if let Some(reason) = refusal {
            return Err(error(ErrorCode::FailedPrecondition, reason));
        }
        self.0.store.delete_client(client_id).await?;
        hub.disconnected_since.remove(client_id);
        self.close_connections(client_id);
        self.0.provider_changed.notify_one();
        tracing::info!(client_id, "Installation deleted by an administrator");
        Ok(())
    }

    /// Cancel the client's authenticated transports and forget already-closed ones.
    fn close_connections(&self, client_id: &str) {
        let mut connections = self.0.connections.lock().expect("connections");
        for (_, connection) in connections.iter().filter(|(id, _)| id == client_id) {
            connection.cancel();
        }
        connections.retain(|(_, connection)| !connection.is_cancelled());
    }

    pub(crate) async fn authenticate_client(
        &self,
        context: &CallContext,
    ) -> Result<Installation, OperationError> {
        if context.cancellation.is_cancelled() || self.0.shutdown.is_cancelled() {
            return Err(error(ErrorCode::Unavailable, "call_cancelled"));
        }
        let client_id = self
            .0
            .connections
            .lock()
            .expect("connections")
            .iter()
            .find(|(_, connection)| connection == &context.cancellation)
            .map(|(id, _)| id.clone());
        if let Some(client_id) = client_id {
            let client = self
                .0
                .store
                .client(&client_id)
                .await?
                .ok_or_else(|| error(ErrorCode::Unauthenticated, "access_token_invalid"))?;
            if client.revoked {
                return Err(error(ErrorCode::Unauthenticated, "access_token_revoked"));
            }
            return Ok(client);
        }
        self.authenticate_presented_access_token(context).await
    }

    async fn authenticate_presented_access_token(
        &self,
        context: &CallContext,
    ) -> Result<Installation, OperationError> {
        if context.cancellation.is_cancelled() || self.0.shutdown.is_cancelled() {
            return Err(error(ErrorCode::Unavailable, "call_cancelled"));
        }
        let secret = context
            .access_token
            .as_ref()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| error(ErrorCode::Unauthenticated, "access_token_invalid"))?;
        let (client, expires_at) = self
            .0
            .store
            .client_by_access_token(
                &Sha256::digest(secret.as_bytes()),
                super::authentication::now(self),
            )
            .await?
            .ok_or_else(|| error(ErrorCode::Unauthenticated, "access_token_invalid"))?;
        if client.revoked {
            return Err(error(ErrorCode::Unauthenticated, "access_token_revoked"));
        }
        if expires_at.is_some_and(|expiry| expiry <= super::authentication::now(self)) {
            return Err(error(ErrorCode::Unauthenticated, "access_token_expired"));
        }
        Ok(client)
    }
}
#[async_trait::async_trait]
impl waymark_protocol::ClientAuthentication for Core {
    async fn authenticate_connection(
        &self,
        context: CallContext,
    ) -> Result<AuthenticatedConnection, OperationError> {
        let _hub = self.0.hub.lock().await;
        let client = self.authenticate_presented_access_token(&context).await?;
        let context = CallContext {
            access_token: context.access_token,
            cancellation: self.0.shutdown.child_token(),
        };
        let mut connections = self.0.connections.lock().expect("connections");
        connections.retain(|(_, connection)| !connection.is_cancelled());
        connections.push((client.client_id.clone(), context.cancellation.clone()));
        Ok(AuthenticatedConnection {
            client_id: client.client_id,
            context,
        })
    }
}

impl waymark_protocol::CoreAuthentication for Core {
    fn installation_secret(&self, client_id: &str) -> Result<String, OperationError> {
        let authentication = self
            .authentication()
            .map_err(|_| error(ErrorCode::Unavailable, "authentication_unavailable"))?;
        Ok(authentication.key.installation_secret(client_id))
    }
}
