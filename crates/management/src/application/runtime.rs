//! Process lifetime, initialization and supervised application tasks.
use super::{InterconnectHub, error};
use crate::{Core, CoreConfig, persistence::Store};
use futures_util::FutureExt;
use std::{collections::BTreeMap, path::Path, sync::Arc, time::SystemTime};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use waymark_protocol::{ErrorCode, OperationError, validation};

/// Everything a `Core` handle shares: configuration, persistence, the Interconnect hub and
/// supervised tasks. The last handle requests cancellation; shutdown waits for owned tasks.
pub(crate) struct CoreContext {
    pub config: CoreConfig,
    pub limiter: waymark_http::RateLimiter,
    pub authentication: std::sync::OnceLock<super::authentication::Authentication>,
    pub store: Store,
    /// Also orders every write with the notifications it causes; see `transact_authentication`.
    pub hub: Mutex<InterconnectHub>,
    // Cancellation tokens identify authenticated transports without exposing identity on the wire.
    pub connections: std::sync::Mutex<Vec<(String, CancellationToken)>>,
    pub tasks: TaskTracker,
    pub shutdown: CancellationToken,
    pub failure: std::sync::Mutex<Option<OperationError>>,
    pub wall_start: SystemTime,
    pub instant_start: Instant,
    pub provider: std::sync::OnceLock<super::provider::Provider>,
    pub provider_changed: Arc<tokio::sync::Notify>,
}

impl CoreContext {
    pub fn now(&self) -> std::time::SystemTime {
        self.wall_start + self.instant_start.elapsed()
    }
}

impl Drop for CoreContext {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

impl Core {
    pub(super) fn ensure_running(&self) -> Result<(), OperationError> {
        if self.0.shutdown.is_cancelled() {
            Err(error(ErrorCode::Unavailable, "service_stopped"))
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
                Core(context)
                    .fail(error(ErrorCode::Internal, "background_task_failed"))
                    .await;
            }
            shutdown.cancel();
        });
    }

    pub async fn open(config: CoreConfig, path: impl AsRef<Path>) -> Result<Self, OperationError> {
        Self::initialize(
            config,
            Store::open(Some(path.as_ref())).await?,
            waymark_http::RateLimiter::default(),
        )
        .await
    }

    pub async fn in_memory(config: CoreConfig) -> Result<Self, OperationError> {
        Self::initialize(
            config,
            Store::open(None).await?,
            waymark_http::RateLimiter::default(),
        )
        .await
    }

    pub async fn open_with_limiter(
        config: CoreConfig,
        path: impl AsRef<Path>,
        limiter: waymark_http::RateLimiter,
    ) -> Result<Self, OperationError> {
        Self::initialize(config, Store::open(Some(path.as_ref())).await?, limiter).await
    }
    pub async fn in_memory_with_limiter(
        config: CoreConfig,
        limiter: waymark_http::RateLimiter,
    ) -> Result<Self, OperationError> {
        Self::initialize(config, Store::open(None).await?, limiter).await
    }
    async fn initialize(
        config: CoreConfig,
        store: Store,
        limiter: waymark_http::RateLimiter,
    ) -> Result<Self, OperationError> {
        validation::hostname(&config.zone)?;
        validation::hostname(&config.hostname)?;
        if config.hostname != config.zone
            && !config.hostname.ends_with(&format!(".{}", config.zone))
        {
            return Err(error(ErrorCode::InvalidArgument, "hostname_outside_zone"));
        }
        let persisted = store.load_startup_records().await?;
        let registrations: BTreeMap<_, _> = persisted
            .registrations
            .into_iter()
            .map(|d| (d.route.id.clone(), d))
            .collect();
        if registrations
            .values()
            .any(|registration| registration.route.hostname == config.hostname)
        {
            return Err(error(ErrorCode::AlreadyExists, "hostname_used"));
        }
        let hub = InterconnectHub::new(registrations, persisted.authentication_version);
        let service = Self(Arc::new(CoreContext {
            config,
            limiter,
            authentication: std::sync::OnceLock::new(),
            store,
            hub: Mutex::new(hub),
            connections: Default::default(),
            tasks: TaskTracker::new(),
            shutdown: CancellationToken::new(),
            failure: std::sync::Mutex::new(None),
            wall_start: SystemTime::now(),
            instant_start: tokio::time::Instant::now(),
            provider: std::sync::OnceLock::new(),
            provider_changed: Arc::new(tokio::sync::Notify::new()),
        }));
        Ok(service)
    }

    pub(crate) async fn fail(&self, reason: OperationError) {
        self.0
            .failure
            .lock()
            .expect("failure lock")
            .get_or_insert_with(|| reason.clone());
        let mut hub = self.0.hub.lock().await;
        for session in hub.sessions.values() {
            session.stop(reason.clone());
        }
        hub.sessions.clear();
        for (_, connection) in self.0.connections.lock().expect("connections").iter() {
            connection.cancel();
        }
        self.0.shutdown.cancel();
    }

    /// Observe termination independently of RPC traffic and propagate critical task failure.
    pub async fn wait_stopped(&self) -> Result<(), OperationError> {
        self.0.shutdown.cancelled().await;
        self.0.tasks.close();
        self.0.tasks.wait().await;
        match self.0.failure.lock().expect("failure lock").clone() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub async fn shutdown(&self) -> Result<(), OperationError> {
        self.0.shutdown.cancel();
        self.wait_stopped().await
    }
}
