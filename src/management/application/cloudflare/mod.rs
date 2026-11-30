//! Execute committed Cloudflare work and deduplicate compatible DNS and tunnel writes.
mod dns;
mod retry;
mod tunnels;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Weak},
    time::Duration,
};

use crate::protocol::{ErrorCode, OperationError};
use cloudflare_api::Cloudflare;
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;

use super::{CoreContext, error};
use crate::management::{CloudflareConfig, Core, persistence::CloudflareWork};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct CloudflareSync {
    client: Cloudflare,
    config: CloudflareConfig,
    /// One executor orders Cloudflare writes, including GetTunnel calls.
    operations: Mutex<()>,
}

impl Core {
    /// Start the supervised Cloudflare runner after opening management state.
    pub async fn start_cloudflare(
        &self,
        config: CloudflareConfig,
        client: Cloudflare,
    ) -> Result<(), OperationError> {
        let valid = is_cloudflare_id(&config.account_id)
            && is_cloudflare_id(&config.zone_id)
            && is_proxy_service(&config.proxy_service);
        if !valid {
            return Err(error(
                ErrorCode::InvalidArgument,
                "cloudflare_configuration_invalid",
            ));
        }
        self.ensure_running()?;
        self.0
            .cloudflare
            .set(CloudflareSync {
                client,
                config,
                operations: Mutex::new(()),
            })
            .map_err(|_| error(ErrorCode::FailedPrecondition, "cloudflare_already_started"))?;
        self.spawn_task(run_cloudflare(
            Arc::downgrade(&self.0),
            self.0.shutdown.clone(),
            self.0.cloudflare_changed.clone(),
        ));
        Ok(())
    }

    /// Execute pending Cloudflare work in order. A failed item is retried later with backoff,
    /// and later work for its hostname waits behind it, so it never overtakes it. Work for
    /// other hostnames proceeds.
    async fn cloudflare_pass(
        &self,
        retries: &mut BTreeMap<i64, retry::Retry>,
    ) -> Result<(), OperationError> {
        let mut blocked_hostnames = BTreeSet::new();
        for work in self.0.store.cloudflare_work().await? {
            if blocked_hostnames.contains(&work.hostname) {
                continue;
            }
            if retries
                .get(&work.id)
                .is_some_and(|r| r.next > tokio::time::Instant::now())
            {
                blocked_hostnames.insert(work.hostname);
                continue;
            }
            let outcome =
                tokio::time::timeout(REQUEST_TIMEOUT, self.execute_cloudflare_work(&work))
                    .await
                    .unwrap_or_else(|_| Err(error(ErrorCode::Unavailable, "cloudflare_timeout")));
            match outcome {
                Ok(()) => {
                    retries.remove(&work.id);
                }
                Err(e) if e.code == ErrorCode::Internal => return Err(e),
                Err(e) => {
                    tracing::warn!(hostname=%work.hostname,reason=%e.reason,"DNS work will retry");
                    retries.insert(work.id, retry::Retry::failed(retries.get(&work.id)));
                    blocked_hostnames.insert(work.hostname);
                }
            }
        }
        Ok(())
    }

    /// Publish or remove the hostname's DNS record if the route still calls for it.
    /// The hub lock covers only that check, so a slow Cloudflare call never delays authentication.
    /// A route change after the check queues later work, which corrects the record.
    async fn execute_cloudflare_work(&self, work: &CloudflareWork) -> Result<(), OperationError> {
        let cloudflare = self.0.cloudflare.get().expect("cloudflare started");
        let _execution = cloudflare.operations.lock().await;
        let current_tunnel = self
            .0
            .hub
            .lock()
            .await
            .routes
            .values()
            .find(|route| route.hostname == work.hostname)
            .map(|route| route.tunnel_id.clone());
        if work.delete && current_tunnel.is_none() {
            cloudflare.remove(&work.hostname, &work.tunnel_id).await?;
        }
        if !work.delete && current_tunnel.as_ref() == Some(&work.tunnel_id) {
            cloudflare.publish(&work.hostname, &work.tunnel_id).await?;
        }
        Ok(self.0.store.finish_cloudflare_work(work.id).await?)
    }
}

/// Supervised Cloudflare loop: run a pass, then wait for new work or one second.
async fn run_cloudflare(
    core: Weak<CoreContext>,
    shutdown: CancellationToken,
    changed: Arc<Notify>,
) {
    let mut retries = BTreeMap::new();
    let mut tunnel_retries = BTreeMap::new();
    loop {
        let Some(context) = core.upgrade() else {
            return;
        };
        let service = Core(context);
        let pass = async {
            service.cloudflare_pass(&mut retries).await?;
            service.delete_unused_tunnels(&mut tunnel_retries).await
        };
        let outcome = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return,
            result = pass => result,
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
}

/// Cloudflare account and zone IDs are 32 hexadecimal digits.
fn is_cloudflare_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// An HTTP(S) origin with no path, or a `unix:` socket path, without credentials or query.
fn is_proxy_service(service: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(service) else {
        return false;
    };
    let http_origin =
        matches!(url.scheme(), "http" | "https") && url.host_str().is_some() && url.path() == "/";
    let unix_socket = url.scheme() == "unix"
        && url.host().is_none()
        && url.path().starts_with('/')
        && url.path() != "/";
    (http_origin || unix_socket)
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

/// Clients see only `cloudflare_unavailable`; the operator log keeps Cloudflare's explanation.
fn cloudflare_error(cause: cloudflare_api::Error) -> OperationError {
    tracing::warn!(error = %cause, "Cloudflare API request failed");
    error(ErrorCode::Unavailable, "cloudflare_unavailable")
}
