//! Execute committed Cloudflare work and deduplicate compatible DNS and tunnel writes.
mod dns;
mod retry;
mod tunnels;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Weak},
    time::Duration,
};

use cloudflare_api::Cloudflare;
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;

use super::CoreContext;
use crate::management::{
    CloudflareConfig, Core,
    domain::route::{DnsAction, dns_action},
    error::{Error, Result},
    persistence::CloudflareWork,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct CloudflareSync {
    config: CloudflareConfig,
    /// One executor orders Cloudflare writes, including GetTunnel calls.
    operations: Mutex<()>,
}

impl CloudflareSync {
    pub(crate) fn new(config: CloudflareConfig) -> Result<Self> {
        let valid = cloudflare_api::valid_identifier(&config.account_id)
            && cloudflare_api::valid_identifier(&config.zone_id)
            && cloudflare_api::valid_http_service(&config.proxy_service);
        if !valid {
            return Err(Error::CloudflareConfigurationInvalid);
        }
        Ok(Self {
            config,
            operations: Mutex::new(()),
        })
    }

    fn client(&self) -> &Cloudflare {
        &self.config.client
    }
}

impl Core {
    /// Start the supervised Cloudflare runner.
    pub(super) fn start_cloudflare(&self) {
        self.spawn_task(run_cloudflare(
            Arc::downgrade(&self.0),
            self.0.shutdown.clone(),
            self.0.cloudflare_changed.clone(),
        ));
    }

    /// Execute pending Cloudflare work in order. A failed item is retried later with backoff,
    /// and later work for its hostname waits behind it, so it never overtakes it. Work for
    /// other hostnames proceeds.
    async fn cloudflare_pass(
        &self,
        cloudflare: &CloudflareSync,
        retries: &mut BTreeMap<i64, retry::Retry>,
    ) -> Result<()> {
        let mut blocked_hostnames = BTreeSet::new();
        let pending = {
            let (tx, _) = self.read().await?;
            tx.cloudflare_work().await?
        };
        for work in pending {
            if blocked_hostnames.contains(&work.hostname) {
                continue;
            }
            if retry::waiting(retries, &work.id) {
                blocked_hostnames.insert(work.hostname);
                continue;
            }
            let execution = self.execute_cloudflare_work(cloudflare, &work);
            if let Err(e) = retry::attempt(retries, work.id, execution).await? {
                tracing::warn!(hostname=%work.hostname,reason=%e,"DNS work will retry");
                blocked_hostnames.insert(work.hostname);
            }
        }
        Ok(())
    }

    /// Publish or remove the hostname's DNS record if the route still calls for it.
    /// A route change after the check queues later work, which corrects the record.
    async fn execute_cloudflare_work(
        &self,
        cloudflare: &CloudflareSync,
        work: &CloudflareWork,
    ) -> Result<()> {
        let _execution = cloudflare.operations.lock().await;
        let current_tunnel = {
            let (tx, _) = self.read().await?;
            tx.route_by_hostname(&work.hostname)
                .await?
                .map(|route| route.tunnel_id)
        };
        match dns_action(work.delete, &work.tunnel_id, current_tunnel.as_deref()) {
            DnsAction::Publish => cloudflare.publish(&work.hostname, &work.tunnel_id).await?,
            DnsAction::Remove => cloudflare.remove(&work.hostname, &work.tunnel_id).await?,
            DnsAction::Skip => (),
        }
        let write = self.write().await?;
        write.tx.finish_cloudflare_work(work.id).await?;
        write.commit().await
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
        let Some(cloudflare) = &service.0.cloudflare else {
            return;
        };
        let pass = async {
            service.cloudflare_pass(cloudflare, &mut retries).await?;
            service
                .delete_unused_tunnels(cloudflare, &mut tunnel_retries)
                .await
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

/// Tunnel IDs are stored as text; Cloudflare requests take a UUID.
fn tunnel_uuid(id: &str) -> Result<uuid::Uuid> {
    uuid::Uuid::parse_str(id).map_err(|_| Error::TunnelIdInvalid)
}

/// Clients see only `cloudflare_unavailable`; the operator log keeps Cloudflare's explanation.
fn cloudflare_error(cause: cloudflare_api::Error) -> Error {
    tracing::warn!(error = %cause, "Cloudflare API request failed");
    Error::CloudflareUnavailable
}
