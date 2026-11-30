//! Process lifetime, initialization and supervised application tasks.
use super::{
    InterconnectHub,
    authentication::{Authentication, now},
    cloudflare::CloudflareSync,
};
use crate::management::{
    Core, CoreConfig, CoreOptions,
    authentication::BootstrapAccount,
    error::{Error, Result},
    persistence::{Store, Tx},
};
use crate::protocol::validation;
use futures_util::FutureExt;
use std::{sync::Arc, time::SystemTime};
use tokio::sync::{Mutex, MutexGuard};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

/// Everything a `Core` handle shares: configuration, persistence, the Interconnect hub and
/// supervised tasks. The last handle requests cancellation; shutdown waits for owned tasks.
pub(crate) struct CoreContext {
    pub config: CoreConfig,
    pub limiter: crate::rate_limit::RateLimiter,
    pub sso_limiter: crate::rate_limit::SsoLimiter,
    pub authentication: Authentication,
    pub store: Store,
    /// Also orders every write with the notifications it causes; see `Core::write`.
    pub hub: Mutex<InterconnectHub>,
    pub tasks: TaskTracker,
    pub shutdown: CancellationToken,
    pub failure: std::sync::Mutex<Option<Error>>,
    clock: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    pub cloudflare: Option<CloudflareSync>,
    pub cloudflare_changed: Arc<tokio::sync::Notify>,
}

impl CoreContext {
    pub fn now(&self) -> SystemTime {
        (self.clock)()
    }
}

impl Drop for CoreContext {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// An open write transaction, the time it runs at, and the hub it holds.
pub(crate) struct Write<'a> {
    pub tx: Tx,
    pub at: i64,
    pub hub: MutexGuard<'a, InterconnectHub>,
}

impl Write<'_> {
    pub(crate) async fn commit(self) -> Result<()> {
        self.tx.commit().await
    }
}

impl Core {
    /// Read in one SQLite snapshot, without the hub. Lock order is hub, then SQLite: a caller
    /// that needs the hub takes it before `read` and never while it holds the `Tx`.
    pub(crate) async fn read(&self) -> Result<(Tx, i64)> {
        let tx = self.0.store.read().await?;
        Ok((tx, now(self)))
    }

    /// Begin a write. It holds the hub, so writes are ordered with the hub changes and
    /// notifications they cause. Never hold it across network I/O.
    pub(crate) async fn write(&self) -> Result<Write<'_>> {
        let hub = self.0.hub.lock().await;
        let at = now(self);
        let tx = self.0.store.write(at).await?;
        Ok(Write { tx, at, hub })
    }

    pub(super) fn ensure_running(&self) -> Result<()> {
        if self.0.shutdown.is_cancelled() {
            Err(Error::ServiceStopped)
        } else {
            Ok(())
        }
    }

    pub(crate) fn spawn_task(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        let core = Arc::downgrade(&self.0);
        let shutdown = self.0.shutdown.clone();
        self.0.tasks.spawn(async move {
            let panicked = std::panic::AssertUnwindSafe(task)
                .catch_unwind()
                .await
                .is_err();
            if !panicked {
                return;
            }
            if let Some(context) = core.upgrade() {
                Core(context).fail(Error::BackgroundTaskFailed).await;
            }
            shutdown.cancel();
        });
    }

    /// Open the database, configure authentication and start the Cloudflare runner. A new
    /// database gets an administrator, whose password is returned once for Core to print.
    /// Existing accounts never receive a replacement password.
    pub async fn start(options: CoreOptions) -> Result<(Self, Option<BootstrapAccount>)> {
        let CoreOptions {
            config,
            key,
            policy,
            database,
            limiter,
            sso_limiter,
            cloudflare,
            clock,
        } = options;
        check_hostnames(&config)?;
        let cloudflare = cloudflare.map(CloudflareSync::new).transpose()?;
        let authentication = Authentication::new(key, policy).await?;
        let store = Store::open(database.as_deref()).await?;
        let routes = store.read().await?.routes().await?;
        if routes.iter().any(|route| route.hostname == config.hostname) {
            return Err(Error::HostnameUsed);
        }
        let hub = InterconnectHub::new(routes.into_iter().map(|route| route.id).collect());
        let core = Self(Arc::new(CoreContext {
            config,
            limiter,
            sso_limiter,
            authentication,
            store,
            hub: Mutex::new(hub),
            tasks: TaskTracker::new(),
            shutdown: CancellationToken::new(),
            failure: std::sync::Mutex::new(None),
            clock,
            cloudflare,
            cloudflare_changed: Arc::new(tokio::sync::Notify::new()),
        }));
        let account = core.initialize_authentication().await?;
        if core.0.cloudflare.is_some() {
            core.start_cloudflare();
        }
        Ok((core, account))
    }

    pub(crate) async fn fail(&self, reason: Error) {
        self.0
            .failure
            .lock()
            .expect("failure lock")
            .get_or_insert(reason);
        let mut hub = self.0.hub.lock().await;
        for session in hub.sessions.values() {
            session.stop(reason);
        }
        hub.sessions.clear();
        self.0.shutdown.cancel();
    }

    /// Observe termination independently of RPC traffic and propagate critical task failure.
    pub async fn wait_stopped(&self) -> Result<()> {
        self.0.shutdown.cancelled().await;
        self.0.tasks.close();
        self.0.tasks.wait().await;
        match *self.0.failure.lock().expect("failure lock") {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.0.shutdown.cancel();
        self.wait_stopped().await
    }
}

fn check_hostnames(config: &CoreConfig) -> Result<()> {
    validation::hostname(&config.zone)
        .and(validation::hostname(&config.hostname))
        .map_err(|_| Error::HostnameInvalid)?;
    validation::management_hostname(&config.hostname, &config.zone)
        .map_err(|_| Error::HostnameOutsideZone)
}
