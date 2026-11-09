//! Tunnel requests reuse the persisted assignment or the installation's stable provider name.
use super::*;
use waymark_protocol::{CallContext, Tunnel};

impl Core {
    /// Prepare Core's assigned tunnel and reserved management hostname before serving publicly.
    /// Restart reconciles the same assignment and DNS record after an interrupted write.
    pub async fn management_tunnel(&self) -> Result<Tunnel, OperationError> {
        let credential = self.bootstrap_local("Core", None).await?;
        let tunnel = self
            .provision_tunnel(CallContext::with_credential(credential.access_token))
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
        tokio::select! {
            biased;
            _ = self.0.shutdown.cancelled() => Err(error(ErrorCode::Unavailable, "service_stopped")),
            result = tokio::time::timeout(REQUEST_TIMEOUT, publish) => {
                result.unwrap_or_else(|_| Err(error(ErrorCode::Unavailable, "provider_timeout")))?;
                Ok(tunnel)
            }
        }
    }
    pub(crate) async fn provision_tunnel(
        &self,
        context: CallContext,
    ) -> Result<Tunnel, OperationError> {
        let request = async {
            let client = {
                let _state = self.0.state.lock().await;
                let client = self.authenticate_client(&context).await?;
                if let Some(access) = self.0.store.tunnel(&client.client_id).await? {
                    return Ok(access);
                }
                client
            };
            let provider = self
                .0
                .provider
                .get()
                .ok_or_else(|| error(ErrorCode::Unavailable, "tunnel_not_provisioned"))?;
            let _execution = provider.operations.lock().await;
            {
                let _state = self.0.state.lock().await;
                self.authenticate_client(&context).await?;
                if let Some(access) = self.0.store.tunnel(&client.client_id).await? {
                    return Ok(access);
                }
            }
            let access = provider.tunnel(&client.client_id).await?;
            let _state = self.0.state.lock().await;
            self.authenticate_client(&context).await?;
            self.0
                .store
                .assign_tunnel(&client.client_id, &access)
                .await?;
            Ok(access)
        };
        tokio::select! {
            biased;
            _ = context.cancellation.cancelled() => Err(error(ErrorCode::Unavailable, "call_cancelled")),
            _ = self.0.shutdown.cancelled() => Err(error(ErrorCode::Unavailable, "service_stopped")),
            result = tokio::time::timeout(REQUEST_TIMEOUT, request) => {
                result.unwrap_or_else(|_| Err(error(ErrorCode::Unavailable, "provider_timeout")))
            }
        }
    }
}

impl Provider {
    async fn tunnel(&self, client_id: &str) -> Result<Tunnel, OperationError> {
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
        Ok(Tunnel {
            id: tunnel.id.to_string(),
            token,
        })
    }
}
