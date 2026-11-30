//! Tunnel requests reuse the persisted assignment or the installation's stable Cloudflare name.
//! A tunnel nothing uses any more, after its installation was deleted, is deleted at Cloudflare.
use super::*;
use crate::management::persistence::{AssignedTunnel, Installation};
use crate::protocol::CallContext;
use std::future::Future;
use uuid::Uuid;

impl Core {
    /// Prepare Core's assigned tunnel and reserved management hostname before serving publicly.
    /// Restart reconciles the same assignment and DNS record after an interrupted write.
    pub async fn management_tunnel(&self) -> Result<AssignedTunnel, OperationError> {
        let access_token = self.bootstrap_local("Core", None).await?;
        let tunnel = self
            .provision_tunnel(CallContext::with_access_token(access_token.access_token))
            .await?;
        let cloudflare = self
            .0
            .cloudflare
            .get()
            .ok_or_else(|| error(ErrorCode::Unavailable, "cloudflare_not_started"))?;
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

    pub(crate) async fn provision_tunnel(
        &self,
        context: CallContext,
    ) -> Result<AssignedTunnel, OperationError> {
        self.assign_tunnel(&context).await
    }

    /// Reuse the installation's stored tunnel, or find or create its Cloudflare tunnel and store
    /// it. The installation is authenticated again around each step because the Cloudflare call is
    /// slow.
    async fn assign_tunnel(&self, context: &CallContext) -> Result<AssignedTunnel, OperationError> {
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
    ) -> Result<AssignedTunnel, OperationError> {
        let cloudflare = self
            .0
            .cloudflare
            .get()
            .ok_or_else(|| error(ErrorCode::Unavailable, "tunnel_not_provisioned"))?;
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
    ) -> Result<(), OperationError> {
        let hub = self.0.hub.lock().await;
        if let Err(reason) = self.authenticate_installation(&hub, context).await {
            self.0.store.record_unused_tunnel(tunnel).await?;
            self.0.cloudflare_changed.notify_one();
            return Err(reason.into());
        }
        Ok(self.0.store.assign_tunnel(installation_id, tunnel).await?)
    }

    async fn stored_tunnel(
        &self,
        context: &CallContext,
    ) -> Result<(Installation, Option<AssignedTunnel>), OperationError> {
        let hub = self.0.hub.lock().await;
        let installation = self.authenticate_installation(&hub, context).await?;
        let tunnel = self.0.store.tunnel(&installation.id).await?;
        Ok((installation, tunnel))
    }

    /// Delete each unused tunnel at Cloudflare, then forget it. A failed deletion, such as one
    /// Cloudflare refuses while a connector is still attached, is retried later with backoff.
    pub(super) async fn delete_unused_tunnels(
        &self,
        retries: &mut BTreeMap<String, retry::Retry>,
    ) -> Result<(), OperationError> {
        let unused = self.0.store.unused_tunnels().await?;
        retries.retain(|id, _| unused.contains(id));
        for id in unused {
            if retries
                .get(&id)
                .is_some_and(|r| r.next > tokio::time::Instant::now())
            {
                continue;
            }
            let outcome = tokio::time::timeout(REQUEST_TIMEOUT, self.delete_unused_tunnel(&id))
                .await
                .unwrap_or_else(|_| Err(error(ErrorCode::Unavailable, "cloudflare_timeout")));
            match outcome {
                Ok(()) => {
                    retries.remove(&id);
                    tracing::info!(tunnel_id = id, "Unused tunnel deleted");
                }
                Err(e) if e.code == ErrorCode::Internal => return Err(e),
                Err(e) => {
                    tracing::warn!(tunnel_id = id, reason = %e.reason, "Tunnel deletion will retry");
                    let retry = retry::Retry::failed(retries.get(&id));
                    retries.insert(id, retry);
                }
            }
        }
        Ok(())
    }

    async fn delete_unused_tunnel(&self, id: &str) -> Result<(), OperationError> {
        let cloudflare = self.0.cloudflare.get().expect("cloudflare started");
        let _execution = cloudflare.operations.lock().await;
        if !self.0.store.tunnel_is_unused(id).await? {
            return Ok(());
        }
        let tunnel_id = Uuid::parse_str(id)
            .map_err(|_| error(ErrorCode::FailedPrecondition, "tunnel_id_invalid"))?;
        cloudflare.delete_tunnel(tunnel_id).await?;
        Ok(self.0.store.forget_tunnel(id).await?)
    }

    /// Bound Cloudflare I/O by `REQUEST_TIMEOUT`, the call's cancellation and service shutdown.
    async fn with_cloudflare_deadline<T>(
        &self,
        cancellation: &CancellationToken,
        work: impl Future<Output = Result<T, OperationError>>,
    ) -> Result<T, OperationError> {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(error(ErrorCode::Unavailable, "call_cancelled")),
            _ = self.0.shutdown.cancelled() => Err(error(ErrorCode::Unavailable, "service_stopped")),
            result = tokio::time::timeout(REQUEST_TIMEOUT, work) => {
                result.unwrap_or_else(|_| Err(error(ErrorCode::Unavailable, "cloudflare_timeout")))
            }
        }
    }
}

impl CloudflareSync {
    /// Delete the tunnel unless Cloudflare lists it as deleted already.
    async fn delete_tunnel(&self, id: Uuid) -> Result<(), OperationError> {
        if self
            .client
            .tunnel_exists(&self.config.account_id, id)
            .await
            .map_err(cloudflare_error)?
        {
            match self.client.delete_tunnel(&self.config.account_id, id).await {
                Ok(()) | Err(cloudflare_api::Error::Rejected { status: 404, .. }) => (),
                Err(error) => return Err(cloudflare_error(error)),
            }
        }
        Ok(())
    }

    async fn find_installation_tunnel(
        &self,
        installation_id: &str,
    ) -> Result<Option<cloudflare_api::Tunnel>, OperationError> {
        let name = format!("waymark-{installation_id}");
        let tunnels = self
            .client
            .tunnels_named(&self.config.account_id, &name)
            .await
            .map_err(cloudflare_error)?;
        let mut matching = tunnels
            .into_iter()
            .filter(|tunnel| tunnel.name.as_deref() == Some(&name));
        let existing = matching.next();
        if matching.next().is_some() {
            return Err(error(ErrorCode::Unavailable, "cloudflare_tunnel_conflict"));
        }
        Ok(existing)
    }

    async fn tunnel(&self, installation_id: &str) -> Result<AssignedTunnel, OperationError> {
        let tunnel = match self.find_installation_tunnel(installation_id).await? {
            Some(tunnel) => tunnel,
            None => self
                .client
                .create_tunnel(
                    &self.config.account_id,
                    &format!("waymark-{installation_id}"),
                )
                .await
                .map_err(cloudflare_error)?,
        };
        self.client
            .replace_http_service(
                &self.config.account_id,
                tunnel.id,
                &self.config.proxy_service,
            )
            .await
            .map_err(cloudflare_error)?;
        let token = self
            .client
            .tunnel_token(&self.config.account_id, tunnel.id)
            .await
            .map_err(cloudflare_error)?;
        Ok(AssignedTunnel {
            id: tunnel.id.to_string(),
            token,
        })
    }
}
