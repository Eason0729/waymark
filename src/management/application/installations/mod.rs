//! Installation initialization, access token checks and revocation use cases.
mod approval;
mod refresh;
use super::{error, new_id};
use crate::management::Core;
use crate::management::{InstallationAccessToken, persistence::Installation};
use crate::protocol::{AuthenticatedConnection, CallContext, ErrorCode, OperationError};
use sha2::{Digest, Sha256};

impl Core {
    /// Used by Core initialization, not exposed as a remotely callable operation.
    /// Restart reuses the original access token, including its revoked status.
    pub async fn bootstrap_local(
        &self,
        name: &str,
        tunnel: Option<crate::management::AssignedTunnel>,
    ) -> Result<InstallationAccessToken, OperationError> {
        let _hub = self.0.hub.lock().await;
        self.ensure_running()?;
        if let Some(access_token) = self.0.store.local_access_token().await? {
            return Ok(access_token);
        }
        let secret = format!("wm_{}_{}", new_id(), new_id());
        let installation = Installation {
            id: new_id(),
            display_name: name.to_owned(),
            approved_at: Some(self.0.now()),
            revoked: false,
        };
        self.0
            .store
            .initialize_local(
                &installation,
                &secret,
                Sha256::digest(secret.as_bytes()).to_vec(),
                tunnel,
            )
            .await?;
        Ok(InstallationAccessToken {
            installation_id: installation.id,
            access_token: secret,
            expires_at: None,
        })
    }

    /// The acting user ID must originate from an authenticated central session.
    pub async fn revoke_installation(
        &self,
        acting_user_id: &str,
        installation_id: &str,
    ) -> Result<(), OperationError> {
        let hub = self.0.hub.lock().await;
        self.require_admin(acting_user_id).await?;
        let installation = self
            .0
            .store
            .installation(installation_id)
            .await?
            .ok_or_else(|| error(ErrorCode::NotFound, "installation_unknown"))?;
        if installation.revoked {
            return Ok(());
        }
        self.0.store.revoke_installation(installation_id).await?;
        tracing::info!(installation_id, "Installation revoked");
        if let Some(session) = hub.sessions.get(installation_id) {
            session.stop(error(ErrorCode::Unauthenticated, "access_token_revoked"));
        }
        hub.close_connections(installation_id);
        Ok(())
    }

    /// Delete a disconnected installation with no routes, requiring confirmation for recent activity.
    pub async fn delete_installation(
        &self,
        acting_user_id: &str,
        installation_id: &str,
        force: bool,
    ) -> Result<(), OperationError> {
        let mut hub = self.0.hub.lock().await;
        self.require_admin(acting_user_id).await?;
        if self.0.store.installation(installation_id).await?.is_none() {
            let at = super::authentication::now(self);
            return Err(
                if self
                    .0
                    .store
                    .has_installation_request(installation_id, at)
                    .await?
                {
                    error(ErrorCode::FailedPrecondition, "installation_not_installed")
                } else {
                    error(ErrorCode::NotFound, "installation_unknown")
                },
            );
        }
        let core_installation = self.0.store.local_access_token().await?;
        let refusal =
            if core_installation.is_some_and(|core| core.installation_id == installation_id) {
                Some("installation_used_by_core")
            } else if hub.is_connected(installation_id) {
                Some("installation_connected")
            } else if hub
                .routes
                .values()
                .any(|r| r.installation_id == installation_id)
            {
                Some("installation_has_routes")
            } else if !force && hub.recently_connected(installation_id) {
                Some("installation_recently_connected")
            } else {
                None
            };
        if let Some(reason) = refusal {
            return Err(error(ErrorCode::FailedPrecondition, reason));
        }
        self.0.store.delete_installation(installation_id).await?;
        hub.disconnected_since.remove(installation_id);
        hub.close_connections(installation_id);
        hub.connections.remove(installation_id);
        self.0.cloudflare_changed.notify_one();
        tracing::info!(installation_id, "Installation deleted by an administrator");
        Ok(())
    }

    pub(crate) async fn authenticate_installation(
        &self,
        hub: &super::InterconnectHub,
        context: &CallContext,
    ) -> Result<Installation, OperationError> {
        if context.cancellation.is_cancelled() || self.0.shutdown.is_cancelled() {
            return Err(error(ErrorCode::Unavailable, "call_cancelled"));
        }
        if let Some(installation_id) = &context.connection_installation_id {
            let connection = hub
                .connections
                .get(installation_id)
                .filter(|c| c.cancel == context.cancellation)
                .ok_or_else(|| error(ErrorCode::Unavailable, "connection_closed"))?;
            if connection
                .expires_at
                .is_some_and(|at| at <= super::authentication::now(self))
            {
                connection.cancel.cancel();
                return Err(error(ErrorCode::Unavailable, "access_token_expired"));
            }
            return Ok(connection.installation.clone());
        }
        self.authenticate_presented_access_token(context)
            .await
            .map(|(installation, _)| installation)
    }

    async fn authenticate_presented_access_token(
        &self,
        context: &CallContext,
    ) -> Result<(Installation, Option<i64>), OperationError> {
        if context.cancellation.is_cancelled() || self.0.shutdown.is_cancelled() {
            return Err(error(ErrorCode::Unavailable, "call_cancelled"));
        }
        let secret = context
            .access_token
            .as_ref()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| error(ErrorCode::Unauthenticated, "access_token_invalid"))?;
        let at = super::authentication::now(self);
        let (installation, expires_at) = self
            .0
            .store
            .installation_by_access_token(&Sha256::digest(secret.as_bytes()))
            .await?
            .ok_or_else(|| error(ErrorCode::Unauthenticated, "access_token_invalid"))?;
        if installation.revoked {
            return Err(error(ErrorCode::Unauthenticated, "access_token_revoked"));
        }
        if expires_at.is_some_and(|expiry| expiry <= at) {
            return Err(error(ErrorCode::Unauthenticated, "access_token_expired"));
        }
        Ok((installation, expires_at))
    }
}
#[async_trait::async_trait]
impl crate::protocol::InstallationAuthentication for Core {
    async fn authenticate_connection(&self, access_token: &str) -> Result<String, OperationError> {
        let (installation, _) = self
            .authenticate_presented_access_token(&CallContext::with_access_token(access_token))
            .await?;
        Ok(installation.id)
    }

    async fn open_connection(
        &self,
        access_token: &str,
    ) -> Result<AuthenticatedConnection, OperationError> {
        let mut hub = self.0.hub.lock().await;
        let (installation, expires_at) = self
            .authenticate_presented_access_token(&CallContext::with_access_token(access_token))
            .await?;
        let mut context = CallContext::anonymous();
        context.cancellation = self.0.shutdown.child_token();
        let installation_id = installation.id.clone();
        context.connection_installation_id = Some(installation_id.clone());
        hub.open_connection(super::hub::InterconnectConnection {
            installation,
            cancel: context.cancellation.clone(),
            expires_at,
        });
        Ok(AuthenticatedConnection {
            installation_id,
            context,
            expires_at,
        })
    }

    async fn end_connection(&self, connection: &AuthenticatedConnection) {
        self.0.hub.lock().await.end_connection(
            &connection.installation_id,
            &connection.context.cancellation,
        );
    }

    fn now(&self) -> i64 {
        super::authentication::now(self)
    }
}

impl crate::protocol::CoreAuthentication for Core {
    fn installation_secret(&self, installation_id: &str) -> Result<String, OperationError> {
        let authentication = self
            .authentication()
            .map_err(|_| error(ErrorCode::Unavailable, "authentication_unavailable"))?;
        Ok(authentication.key.installation_secret(installation_id))
    }
}
