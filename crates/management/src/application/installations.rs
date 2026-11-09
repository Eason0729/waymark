//! Installation initialization, credential checks and revocation use cases.
mod approval;
mod refresh;
use super::state::*;
use crate::Core;
use crate::{InstallationCredential, persistence::Installation};
use sha2::{Digest, Sha256};
use waymark_protocol::{CallContext, ErrorCode, OperationError, interconnect::*};

impl Core {
    /// Used by Core initialization, not exposed as a remotely callable operation.
    /// Restart reuses the original credential, including its revoked status.
    pub async fn bootstrap_local(
        &self,
        name: &str,
        tunnel: Option<Tunnel>,
    ) -> Result<InstallationCredential, OperationError> {
        let _state = self.0.state.lock().await;
        self.ensure_running()?;
        if let Some(credential) = self.0.store.local_credential().await? {
            return Ok(credential);
        }
        let secret = format!("wm_{}_{}", id(), id());
        let client = Installation {
            client_id: id(),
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
        Ok(InstallationCredential {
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
        let mut state = self.0.state.lock().await;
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
        let revision = state.authentication_version + 1;
        self.0.store.revoke_client(client_id, revision).await?;
        state.authentication_version = revision;
        self.0
            .connections
            .lock()
            .expect("connections")
            .retain(|(id, connection)| {
                if id == client_id {
                    connection.cancel();
                    false
                } else {
                    !connection.is_cancelled()
                }
            });
        if let Some(session) = state.sessions.get(client_id) {
            session.stop(error(ErrorCode::Unauthenticated, "credential_revoked"));
        }
        Self::notify_authentication(&mut state);
        Ok(())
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
                .ok_or_else(|| error(ErrorCode::Unauthenticated, "credential_invalid"))?;
            if client.revoked {
                return Err(error(ErrorCode::Unauthenticated, "credential_revoked"));
            }
            return Ok(client);
        }
        self.authenticate_presented_credential(context).await
    }

    async fn authenticate_presented_credential(
        &self,
        context: &CallContext,
    ) -> Result<Installation, OperationError> {
        if context.cancellation.is_cancelled() || self.0.shutdown.is_cancelled() {
            return Err(error(ErrorCode::Unavailable, "call_cancelled"));
        }
        let secret = context
            .credential
            .as_ref()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| error(ErrorCode::Unauthenticated, "credential_invalid"))?;
        let (client, expires_at) = self
            .0
            .store
            .client_by_credential(
                &Sha256::digest(secret.as_bytes()),
                super::authentication::now(self),
            )
            .await?
            .ok_or_else(|| error(ErrorCode::Unauthenticated, "credential_invalid"))?;
        if client.revoked {
            return Err(error(ErrorCode::Unauthenticated, "credential_revoked"));
        }
        if expires_at.is_some_and(|expiry| expiry <= super::authentication::now(self)) {
            return Err(error(ErrorCode::Unauthenticated, "credential_expired"));
        }
        Ok(client)
    }
}
#[async_trait::async_trait]
impl waymark_protocol::ClientAuthentication for Core {
    async fn authenticate_connection(
        &self,
        context: CallContext,
    ) -> Result<CallContext, OperationError> {
        let _state = self.0.state.lock().await;
        let client = self.authenticate_presented_credential(&context).await?;
        let context = CallContext {
            credential: context.credential,
            cancellation: self.0.shutdown.child_token(),
        };
        let mut connections = self.0.connections.lock().expect("connections");
        connections.retain(|(_, connection)| !connection.is_cancelled());
        connections.push((client.client_id, context.cancellation.clone()));
        Ok(context)
    }
}
