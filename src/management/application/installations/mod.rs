//! Installation initialization, access token checks and revocation use cases.
mod approval;
mod refresh;
use super::{
    Write,
    authorization::{Role, authorize},
    new_id,
};
use crate::management::{
    Core, InstallationAccessToken,
    domain::installation::{self, Installation},
    error::{Error, Result},
    persistence::Tx,
};
use crate::protocol::CallContext;
use sha2::{Digest, Sha256};

impl Core {
    /// Used by Core initialization, not exposed as a remotely callable operation.
    /// Restart reuses the original access token, including its revoked status.
    pub async fn bootstrap_local(
        &self,
        name: &str,
        tunnel: Option<crate::management::AssignedTunnel>,
    ) -> Result<InstallationAccessToken> {
        let write = self.write().await?;
        self.ensure_running()?;
        if let Some(access_token) = write.tx.local_access_token().await? {
            return Ok(access_token);
        }
        let secret = format!("wm_{}_{}", new_id(), new_id());
        let installation = Installation {
            id: new_id(),
            display_name: name.to_owned(),
            approved_at: Some(self.0.now()),
            revoked: false,
        };
        write
            .tx
            .initialize_local(
                &installation,
                &secret,
                Sha256::digest(secret.as_bytes()).to_vec(),
                tunnel,
            )
            .await?;
        write.commit().await?;
        Ok(InstallationAccessToken {
            installation_id: installation.id,
            access_token: secret,
            expires_at: None,
        })
    }

    /// An administrator revokes an installation.
    pub async fn revoke_installation(
        &self,
        dashboard_token: &str,
        installation_id: &str,
    ) -> Result<()> {
        self.authentication()?;
        let write = self.write().await?;
        authorize(&write.tx, dashboard_token, write.at, Role::Administrator).await?;
        let installation = write
            .tx
            .installation(installation_id)
            .await?
            .ok_or(Error::InstallationUnknown)?;
        if installation.revoked {
            return Ok(());
        }
        write.tx.revoke_installation(installation_id).await?;
        let Write { tx, hub, .. } = write;
        tx.commit().await?;
        tracing::info!(installation_id, "Installation revoked");
        if let Some(session) = hub.sessions.get(installation_id) {
            session.stop(Error::AccessTokenRevoked);
        }
        hub.close_connections(installation_id);
        Ok(())
    }

    /// Delete a disconnected installation with no routes, requiring confirmation for recent activity.
    pub async fn delete_installation(
        &self,
        dashboard_token: &str,
        installation_id: &str,
        force: bool,
    ) -> Result<()> {
        self.authentication()?;
        let write = self.write().await?;
        let (tx, at, hub) = (&write.tx, write.at, &write.hub);
        authorize(tx, dashboard_token, at, Role::Administrator).await?;
        let core_installation = tx.local_access_token().await?;
        installation::check_deletion(installation::Deletion {
            installed: tx.installation(installation_id).await?.is_some(),
            requested: tx.has_installation_request(installation_id, at).await?,
            used_by_core: core_installation
                .is_some_and(|core| core.installation_id == installation_id),
            connected: hub.is_connected(installation_id),
            has_routes: tx
                .routes()
                .await?
                .iter()
                .any(|route| route.installation_id == installation_id),
            recently_connected: hub.recently_connected(installation_id),
            force,
        })?;
        tx.delete_installation(installation_id).await?;
        let Write { tx, mut hub, .. } = write;
        tx.commit().await?;
        hub.disconnected_since.remove(installation_id);
        hub.close_connections(installation_id);
        hub.connections.remove(installation_id);
        self.0.cloudflare_changed.notify_one();
        tracing::info!(installation_id, "Installation deleted by an administrator");
        Ok(())
    }

    /// The installation a presented access token belongs to.
    pub(crate) async fn authenticate_connection(&self, access_token: &str) -> Result<String> {
        let (tx, _) = self.read().await?;
        let (installation, _) = self
            .authenticate_presented_access_token(&tx, &CallContext::with_access_token(access_token))
            .await?;
        Ok(installation.id)
    }

    /// Authenticate a presented access token and register the installation's connection,
    /// replacing its previous one. The hub stays locked across both, so a revocation either
    /// refuses the token or closes the connection.
    pub async fn open_connection(&self, access_token: &str) -> Result<AuthenticatedConnection> {
        let mut hub = self.0.hub.lock().await;
        let (installation, expires_at) = {
            let (tx, _) = self.read().await?;
            self.authenticate_presented_access_token(
                &tx,
                &CallContext::with_access_token(access_token),
            )
            .await?
        };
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

    pub async fn end_connection(&self, connection: &AuthenticatedConnection) {
        self.0.hub.lock().await.end_connection(
            &connection.installation_id,
            &connection.context.cancellation,
        );
    }

    /// The secret Core proves it holds to the installation on each connection.
    pub fn installation_secret(&self, installation_id: &str) -> Result<String> {
        Ok(self
            .authentication()?
            .key
            .installation_secret(installation_id))
    }

    /// `tx` reads a presented access token; a connection is checked against the hub.
    pub(crate) async fn authenticate_installation(
        &self,
        hub: &super::InterconnectHub,
        tx: &Tx,
        context: &CallContext,
    ) -> Result<Installation> {
        if context.cancellation.is_cancelled() || self.0.shutdown.is_cancelled() {
            return Err(Error::CallCancelled);
        }
        if let Some(installation_id) = &context.connection_installation_id {
            let connection = hub
                .connections
                .get(installation_id)
                .filter(|c| c.cancel == context.cancellation)
                .ok_or(Error::ConnectionClosed)?;
            if connection
                .expires_at
                .is_some_and(|at| at <= super::authentication::now(self))
            {
                connection.cancel.cancel();
                return Err(Error::ConnectionExpired);
            }
            return Ok(connection.installation.clone());
        }
        self.authenticate_presented_access_token(tx, context)
            .await
            .map(|(installation, _)| installation)
    }

    async fn authenticate_presented_access_token(
        &self,
        tx: &Tx,
        context: &CallContext,
    ) -> Result<(Installation, Option<i64>)> {
        if context.cancellation.is_cancelled() || self.0.shutdown.is_cancelled() {
            return Err(Error::CallCancelled);
        }
        let secret = context
            .access_token
            .as_ref()
            .filter(|v| !v.is_empty())
            .ok_or(Error::AccessTokenInvalid)?;
        let at = super::authentication::now(self);
        let (installation, expires_at) = tx
            .installation_by_access_token(&Sha256::digest(secret.as_bytes()))
            .await?
            .ok_or(Error::AccessTokenInvalid)?;
        installation::check_access_token(&installation, expires_at, at)?;
        Ok((installation, expires_at))
    }
}

/// An Interconnect connection whose access token Core accepted.
pub struct AuthenticatedConnection {
    pub installation_id: String,
    /// Attached to every call on the connection; it owns the connection's lifetime.
    pub context: CallContext,
    /// When the access token expires; Core closes the connection then.
    pub expires_at: Option<i64>,
}
