//! Tunnel requests reuse the persisted assignment or the installation's stable provider name.
//! A tunnel nothing uses any more, after its installation was deleted, is deleted at Cloudflare.
use super::*;
use crate::persistence::{AssignedTunnel, Installation};
use std::future::Future;
use uuid::Uuid;
use waymark_protocol::CallContext;

impl Core {
    /// Prepare Core's assigned tunnel and reserved management hostname before serving publicly.
    /// Restart reconciles the same assignment and DNS record after an interrupted write.
    pub async fn management_tunnel(&self) -> Result<AssignedTunnel, OperationError> {
        let access_token = self.bootstrap_local("Core", None).await?;
        let tunnel = self
            .provision_tunnel(CallContext::with_access_token(access_token.access_token))
            .await?;
        let provider = self
            .0
            .provider
            .get()
            .ok_or_else(|| error(ErrorCode::Unavailable, "provider_not_started"))?;
        let publish = async {
            let _execution = provider.operations.lock().await;
            self.ensure_running()?;
            provider.publish(&self.0.config.hostname, &tunnel.id).await
        };
        self.with_provider_deadline(&CancellationToken::new(), publish)
            .await?;
        Ok(tunnel)
    }

    pub(crate) async fn provision_tunnel(
        &self,
        context: CallContext,
    ) -> Result<AssignedTunnel, OperationError> {
        self.with_provider_deadline(&context.cancellation, self.assign_tunnel(&context))
            .await
    }

    /// Reuse the client's stored tunnel, or find or create its provider tunnel and store it.
    /// The client is authenticated again around each step because the provider call is slow.
    async fn assign_tunnel(&self, context: &CallContext) -> Result<AssignedTunnel, OperationError> {
        let (client, stored) = self.stored_tunnel(context).await?;
        if let Some(tunnel) = stored {
            return Ok(tunnel);
        }
        let provider = self
            .0
            .provider
            .get()
            .ok_or_else(|| error(ErrorCode::Unavailable, "tunnel_not_provisioned"))?;
        let _execution = provider.operations.lock().await;
        // Another call may have assigned the tunnel while this one waited for the provider.
        if let (_, Some(tunnel)) = self.stored_tunnel(context).await? {
            return Ok(tunnel);
        }
        let tunnel = provider.tunnel(&client.client_id).await?;
        let _hub = self.0.hub.lock().await;
        self.authenticate_client(context).await?;
        self.0
            .store
            .assign_tunnel(&client.client_id, &tunnel)
            .await?;
        Ok(tunnel)
    }

    async fn stored_tunnel(
        &self,
        context: &CallContext,
    ) -> Result<(Installation, Option<AssignedTunnel>), OperationError> {
        let _hub = self.0.hub.lock().await;
        let client = self.authenticate_client(context).await?;
        let tunnel = self.0.store.tunnel(&client.client_id).await?;
        Ok((client, tunnel))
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
                .unwrap_or_else(|_| Err(error(ErrorCode::Unavailable, "provider_timeout")));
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
        let provider = self.0.provider.get().expect("provider started");
        let _execution = provider.operations.lock().await;
        provider.delete_tunnel(id).await?;
        self.0.store.forget_tunnel(id).await
    }

    /// Bound provider I/O by `REQUEST_TIMEOUT`, the call's cancellation and service shutdown.
    async fn with_provider_deadline<T>(
        &self,
        cancellation: &CancellationToken,
        work: impl Future<Output = Result<T, OperationError>>,
    ) -> Result<T, OperationError> {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(error(ErrorCode::Unavailable, "call_cancelled")),
            _ = self.0.shutdown.cancelled() => Err(error(ErrorCode::Unavailable, "service_stopped")),
            result = tokio::time::timeout(REQUEST_TIMEOUT, work) => {
                result.unwrap_or_else(|_| Err(error(ErrorCode::Unavailable, "provider_timeout")))
            }
        }
    }
}

impl Provider {
    /// Delete the tunnel unless Cloudflare lists it as deleted already.
    async fn delete_tunnel(&self, tunnel_id: &str) -> Result<(), OperationError> {
        let tunnel = Uuid::parse_str(tunnel_id)
            .map_err(|_| error(ErrorCode::FailedPrecondition, "tunnel_id_invalid"))?;
        let tunnels = self
            .client
            .tunnels(&self.config.account_id)
            .await
            .map_err(provider_error)?;
        if tunnels.iter().any(|existing| existing.id == tunnel) {
            self.client
                .delete_tunnel(&self.config.account_id, tunnel)
                .await
                .map_err(provider_error)?;
        }
        Ok(())
    }

    async fn tunnel(&self, client_id: &str) -> Result<AssignedTunnel, OperationError> {
        let name = format!("waymark-{client_id}");
        let tunnels = self
            .client
            .tunnels(&self.config.account_id)
            .await
            .map_err(provider_error)?;
        let mut matching = tunnels
            .iter()
            .filter(|tunnel| tunnel.name.as_deref() == Some(&name));
        let existing = matching.next();
        if matching.next().is_some() {
            return Err(error(ErrorCode::Unavailable, "provider_tunnel_conflict"));
        }
        let tunnel = match existing {
            Some(tunnel) => tunnel.clone(),
            None => self
                .client
                .create_tunnel(&self.config.account_id, &name)
                .await
                .map_err(provider_error)?,
        };
        self.client
            .replace_http_service(
                &self.config.account_id,
                tunnel.id,
                &self.config.proxy_service,
            )
            .await
            .map_err(provider_error)?;
        let token = self
            .client
            .tunnel_token(&self.config.account_id, tunnel.id)
            .await
            .map_err(provider_error)?;
        Ok(AssignedTunnel {
            id: tunnel.id.to_string(),
            token,
        })
    }
}
