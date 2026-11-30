//! Tunnel requests reuse the persisted assignment or the installation's stable Cloudflare name.
//! A tunnel nothing uses any more, after its installation was deleted, is deleted at Cloudflare.
use super::*;
use crate::management::{domain::installation::Installation, persistence::AssignedTunnel};
use crate::protocol::{CallContext, InstallationAccessToken};
use std::future::Future;
use uuid::Uuid;

impl Core {
    /// Prepare the tunnel of Core's own installation, `local`, and the reserved management
    /// hostname before serving publicly. Restart reconciles the same assignment and DNS record
    /// after an interrupted write.
    pub async fn management_tunnel(
        &self,
        local: &InstallationAccessToken,
    ) -> Result<AssignedTunnel> {
        let tunnel = self
            .provision_tunnel(CallContext::with_access_token(local.access_token.as_str()))
            .await?;
        let cloudflare = self
            .0
            .cloudflare
            .as_ref()
            .ok_or(Error::TunnelNotProvisioned)?;
        let publish = async {
            let _execution = cloudflare.operations.lock().await;
            self.ensure_running()?;
            cloudflare
                .publish(&self.0.config.hostname, &tunnel.id)
                .await
        };
        self.with_cloudflare_deadline(&CancellationToken::new(), publish)
            .await?;
        Ok(tunnel)
    }

    pub(crate) async fn provision_tunnel(&self, context: CallContext) -> Result<AssignedTunnel> {
        self.assign_tunnel(&context).await
    }

    /// Reuse the installation's stored tunnel, or find or create its Cloudflare tunnel and store
    /// it. The installation is authenticated again around each step because the Cloudflare call is
    /// slow.
    async fn assign_tunnel(&self, context: &CallContext) -> Result<AssignedTunnel> {
        let (installation, stored) = self.stored_tunnel(context).await?;
        if let Some(tunnel) = stored {
            return Ok(tunnel);
        }
        // Finish recording a successful Cloudflare call even if the WebSocket closes.
        let core = self.clone();
        let context = context.clone();
        self.0
            .tasks
            .spawn(async move {
                core.create_and_assign_tunnel(&context, &installation.id)
                    .await
            })
            .await
            .map_err(crate::management::persistence::storage_error)?
    }

    async fn create_and_assign_tunnel(
        &self,
        context: &CallContext,
        installation_id: &str,
    ) -> Result<AssignedTunnel> {
        let cloudflare = self
            .0
            .cloudflare
            .as_ref()
            .ok_or(Error::TunnelNotProvisioned)?;
        let _execution = self
            .with_cloudflare_deadline(&context.cancellation, async {
                Ok(cloudflare.operations.lock().await)
            })
            .await?;
        if let (_, Some(tunnel)) = self.stored_tunnel(context).await? {
            return Ok(tunnel);
        }
        let tunnel = self
            .with_cloudflare_deadline(
                &CancellationToken::new(),
                cloudflare.tunnel(installation_id),
            )
            .await?;
        self.finish_tunnel_assignment(context, installation_id, &tunnel)
            .await?;
        Ok(tunnel)
    }

    async fn finish_tunnel_assignment(
        &self,
        context: &CallContext,
        installation_id: &str,
        tunnel: &AssignedTunnel,
    ) -> Result<()> {
        let write = self.write().await?;
        let refusal = match self
            .authenticate_installation(&write.hub, &write.tx, context)
            .await
        {
            Err(reason) => Some(reason),
            Ok(_) => write
                .tx
                .installation(installation_id)
                .await?
                .filter(|installation| installation.revoked)
                .map(|_| Error::AccessTokenRevoked),
        };
        if let Some(reason) = refusal {
            write.tx.record_unused_tunnel(tunnel).await?;
            write.commit().await?;
            self.0.cloudflare_changed.notify_one();
            return Err(reason);
        }
        write.tx.assign_tunnel(installation_id, tunnel).await?;
        write.commit().await
    }

    async fn stored_tunnel(
        &self,
        context: &CallContext,
    ) -> Result<(Installation, Option<AssignedTunnel>)> {
        let hub = self.0.hub.lock().await;
        let (tx, _) = self.read().await?;
        let installation = self.authenticate_installation(&hub, &tx, context).await?;
        let tunnel = tx.tunnel(&installation.id).await?;
        Ok((installation, tunnel))
    }

    /// Delete each unused tunnel at Cloudflare, then forget it. A failed deletion, such as one
    /// Cloudflare refuses while a connector is still attached, is retried later with backoff.
    pub(super) async fn delete_unused_tunnels(
        &self,
        cloudflare: &CloudflareSync,
        retries: &mut BTreeMap<String, retry::Retry>,
    ) -> Result<()> {
        let unused = self.read().await?.0.unused_tunnels().await?;
        retries.retain(|id, _| unused.contains(id));
        for id in unused {
            if retries
                .get(&id)
                .is_some_and(|r| r.next > tokio::time::Instant::now())
            {
                continue;
            }
            let outcome =
                tokio::time::timeout(REQUEST_TIMEOUT, self.delete_unused_tunnel(cloudflare, &id))
                    .await
                    .unwrap_or(Err(Error::CloudflareTimeout));
            match outcome {
                Ok(()) => {
                    retries.remove(&id);
                    tracing::info!(tunnel_id = id, "Unused tunnel deleted");
                }
                Err(e) if e.kind() == Kind::Internal => return Err(e),
                Err(e) => {
                    tracing::warn!(tunnel_id = id, reason = %e, "Tunnel deletion will retry");
                    let retry = retry::Retry::failed(retries.get(&id));
                    retries.insert(id, retry);
                }
            }
        }
        Ok(())
    }

    async fn delete_unused_tunnel(&self, cloudflare: &CloudflareSync, id: &str) -> Result<()> {
        let _execution = cloudflare.operations.lock().await;
        let unused = self.read().await?.0.tunnel_is_unused(id).await?;
        if !unused {
            return Ok(());
        }
        let tunnel_id = Uuid::parse_str(id).map_err(|_| Error::TunnelIdInvalid)?;
        cloudflare.delete_tunnel(tunnel_id).await?;
        let write = self.write().await?;
        write.tx.forget_tunnel(id).await?;
        write.commit().await
    }

    /// Bound Cloudflare I/O by `REQUEST_TIMEOUT`, the call's cancellation and service shutdown.
    async fn with_cloudflare_deadline<T>(
        &self,
        cancellation: &CancellationToken,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(Error::CallCancelled),
            _ = self.0.shutdown.cancelled() => Err(Error::ServiceStopped),
            result = tokio::time::timeout(REQUEST_TIMEOUT, work) => {
                result.unwrap_or(Err(Error::CloudflareTimeout))
            }
        }
    }
}

impl CloudflareSync {
    /// Delete the tunnel unless Cloudflare lists it as deleted already.
    async fn delete_tunnel(&self, id: Uuid) -> Result<()> {
        if self
            .client()
            .tunnel_exists(&self.config.account_id, id)
            .await
            .map_err(cloudflare_error)?
        {
            match self
                .client()
                .delete_tunnel(&self.config.account_id, id)
                .await
            {
                Ok(()) | Err(cloudflare_api::Error::Rejected { status: 404, .. }) => (),
                Err(error) => return Err(cloudflare_error(error)),
            }
        }
        Ok(())
    }

    async fn find_installation_tunnel(
        &self,
        installation_id: &str,
    ) -> Result<Option<cloudflare_api::Tunnel>> {
        let name = format!("waymark-{installation_id}");
        let tunnels = self
            .client()
            .tunnels_named(&self.config.account_id, &name)
            .await
            .map_err(cloudflare_error)?;
        let mut matching = tunnels
            .into_iter()
            .filter(|tunnel| tunnel.name.as_deref() == Some(&name));
        let existing = matching.next();
        if matching.next().is_some() {
            return Err(Error::CloudflareTunnelConflict);
        }
        Ok(existing)
    }

    async fn tunnel(&self, installation_id: &str) -> Result<AssignedTunnel> {
        let tunnel = match self.find_installation_tunnel(installation_id).await? {
            Some(tunnel) => tunnel,
            None => self
                .client()
                .create_tunnel(
                    &self.config.account_id,
                    &format!("waymark-{installation_id}"),
                )
                .await
                .map_err(cloudflare_error)?,
        };
        self.client()
            .replace_http_service(
                &self.config.account_id,
                tunnel.id,
                &self.config.proxy_service,
            )
            .await
            .map_err(cloudflare_error)?;
        let token = self
            .client()
            .tunnel_token(&self.config.account_id, tunnel.id)
            .await
            .map_err(cloudflare_error)?;
        Ok(AssignedTunnel {
            id: tunnel.id.to_string(),
            token,
        })
    }
}
