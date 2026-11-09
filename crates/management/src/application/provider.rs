//! Execute committed provider work and deduplicate compatible DNS and tunnel writes.
mod domains;
mod retry;
mod tunnels;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use cloudflare_api::Cloudflare;
use tokio::sync::Mutex;
use waymark_protocol::{ErrorCode, OperationError};

use super::state::error;
use crate::{CloudflareConfig, Core};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct Provider {
    client: Cloudflare,
    config: CloudflareConfig,
    /// One executor orders provider writes, including GetTunnel calls.
    operations: Mutex<()>,
}

impl Core {
    /// Start the supervised provider runner after opening management state.
    /// Existing callers may continue supplying already-provisioned tunnel access at bootstrap.
    pub async fn start_provider(
        &self,
        config: CloudflareConfig,
        client: Cloudflare,
    ) -> Result<(), OperationError> {
        let valid_service = reqwest::Url::parse(&config.proxy_service).is_ok_and(|url| {
            ((matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some()
                && url.path() == "/")
                || (url.scheme() == "unix"
                    && url.host().is_none()
                    && url.path().starts_with('/')
                    && url.path() != "/"))
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        });
        if [&config.account_id, &config.zone_id]
            .iter()
            .any(|id| id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
            || !valid_service
        {
            return Err(error(
                ErrorCode::InvalidArgument,
                "provider_configuration_invalid",
            ));
        }
        self.ensure_running()?;
        self.0
            .provider
            .set(Provider {
                client,
                config,
                operations: Mutex::new(()),
            })
            .map_err(|_| error(ErrorCode::FailedPrecondition, "provider_already_started"))?;
        let weak = Arc::downgrade(&self.0);
        let shutdown = self.0.shutdown.clone();
        let changed = self.0.provider_changed.clone();
        self.spawn_task(async move {
            let mut retries = BTreeMap::new();
            loop {
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                let service = Core(inner);
                let outcome = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return,
                    result = service.provider_pass(&mut retries) => result,
                };
                if let Err(reason) = outcome {
                    service.fail(reason).await;
                    return;
                }
                // Waiting must not retain the service or its database connection.
                drop(service);
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return,
                    _ = changed.notified() => (),
                    _ = tokio::time::sleep(Duration::from_secs(1)) => (),
                }
            }
        });
        Ok(())
    }

    async fn provider_pass(
        &self,
        retries: &mut BTreeMap<i64, retry::Retry>,
    ) -> Result<(), OperationError> {
        for work in self.0.store.provider_work().await? {
            if retries
                .get(&work.id)
                .is_some_and(|r| r.next > tokio::time::Instant::now())
            {
                break;
            }
            let provider = self.0.provider.get().expect("provider started");
            let outcome = tokio::time::timeout(REQUEST_TIMEOUT, async {
                let _execution = provider.operations.lock().await;
                // Order the provider check and write with new assignments of this hostname.
                let state = self.0.state.lock().await;
                let current = state
                    .registrations
                    .values()
                    .find(|d| d.route.hostname == work.hostname);
                if work.delete {
                    if current.is_none() {
                        provider.remove(&work.hostname, &work.tunnel_id).await?;
                    }
                } else if current.is_some_and(|d| d.tunnel_id == work.tunnel_id) {
                    provider.publish(&work.hostname, &work.tunnel_id).await?;
                }
                self.0.store.finish_provider_work(work.id).await
            })
            .await
            .unwrap_or_else(|_| Err(error(ErrorCode::Unavailable, "provider_timeout")));
            match outcome {
                Ok(()) => {
                    retries.remove(&work.id);
                }
                Err(e) if e.code == ErrorCode::Internal => return Err(e),
                Err(e) => {
                    tracing::warn!(hostname=%work.hostname,reason=%e.reason,"DNS work will retry");
                    retries.insert(work.id, retry::Retry::failed(retries.get(&work.id)));
                    break;
                }
            }
        }
        Ok(())
    }
}

fn provider_error(_: cloudflare_api::Error) -> OperationError {
    error(ErrorCode::Unavailable, "provider_unavailable")
}
