use crate::{
    ApplicationInstance, ApplicationSource, Inner, Proxy, RateLimiter, RoutingTable,
    local_backends::{self, ServiceBackends},
    rebuild_forwarding,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use waymark_protocol::{
    CallContext, ErrorCode, InstallationAccessToken, OperationError, interconnect::*,
};
pub struct InterconnectClient {
    service: waymark_interconnect::InterconnectClient,
    inner: Arc<Inner>,
    /// Labels Core accepted from this client in the current session.
    accepted: BTreeSet<String>,
}
impl InterconnectClient {
    pub fn new(
        service: waymark_interconnect::InterconnectClient,
        installation_access_token: InstallationAccessToken,
        limiter: RateLimiter,
        config: crate::ProxyConfig,
    ) -> Result<(Self, Proxy, ApplicationSource), OperationError> {
        waymark_protocol::validation::hostname(&config.core_hostname)?;
        let (instances_changed, _) = tokio::sync::watch::channel(0);
        let inner = Arc::new(Inner {
            routing: std::sync::RwLock::new(RoutingTable::default()),
            tasks: TaskTracker::new(),
            instances_changed,
            routing_changed: tokio::sync::watch::channel(0).0,
            closed: CancellationToken::new(),
            installation_access_token,
            limiter,
            config,
            authentication: Arc::new(crate::authentication::AuthenticationCache::default()),
        });
        Ok((
            Self {
                service: service.clone(),
                inner: inner.clone(),
                accepted: BTreeSet::new(),
            },
            Proxy {
                inner: inner.clone(),
                client: service,
            },
            ApplicationSource(inner),
        ))
    }
    fn context(&self, cancel: CancellationToken) -> CallContext {
        CallContext {
            access_token: Some(self.inner.installation_access_token.access_token.clone()),
            cancellation: cancel,
        }
    }
    /// Local application instances, unless discovery was invalidated.
    fn observed_instances(&self) -> Result<BTreeMap<String, ApplicationInstance>, OperationError> {
        self.inner
            .routing
            .read()
            .expect("routing")
            .instances
            .clone()
            .ok_or_else(|| OperationError::new(ErrorCode::Unavailable, "observation_lost"))
    }

    /// Add a route for every local label, rebuild forwarding, then report the active labels.
    async fn reconcile(
        &mut self,
        sender: &mpsc::Sender<Labels>,
        cancel: &CancellationToken,
    ) -> Result<(), OperationError> {
        let instances_version = *self.inner.instances_changed.borrow();
        let services = local_backends::service_backends(&self.observed_instances()?)?;
        // A label without local backends may be deleted by an administrator; add it again later.
        self.accepted.retain(|label| services.contains_key(label));
        let mut registration_errors = BTreeMap::new();
        for label in services.keys() {
            match self.add_route(label, cancel).await {
                Err(error) if is_registration_rejected(&error) => {
                    registration_errors.insert(label.clone(), error);
                }
                result => result?,
            }
        }
        {
            let mut routing = self.inner.routing.write().expect("routing");
            // An RPC response for an older inventory must not reject a newly attached command.
            if *self.inner.instances_changed.borrow() == instances_version {
                log_refused_routes(&routing.registration_errors, &registration_errors);
                routing.registration_errors = registration_errors;
            }
        }
        rebuild_forwarding(&self.inner, &self.accepted)?;
        self.report_labels(sender, &services).await
    }

    async fn add_route(
        &mut self,
        label: &str,
        cancel: &CancellationToken,
    ) -> Result<(), OperationError> {
        if self.accepted.contains(label) {
            return Ok(());
        }
        let request = self.context(cancel.clone()).request(Route {
            label: label.to_owned(),
        })?;
        self.service
            .add_route(request)
            .await
            .map_err(OperationError::from)?;
        self.accepted.insert(label.to_owned());
        Ok(())
    }

    /// Report the accepted labels that a local backend serves.
    async fn report_labels(
        &self,
        sender: &mpsc::Sender<Labels>,
        services: &BTreeMap<String, Vec<ServiceBackends>>,
    ) -> Result<(), OperationError> {
        let labels = self
            .accepted
            .iter()
            .filter(|label| services.contains_key(*label))
            .cloned()
            .collect();
        sender
            .send(Labels { labels })
            .await
            .map_err(|_| connection_closed())
    }

    /// One Interconnect session: `Connect` runs until Core or the transport ends it, while local
    /// instance changes add routes and report labels.
    async fn session(&mut self) -> Result<(), OperationError> {
        let cancel = self.inner.closed.child_token();
        let _guard = cancel.clone().drop_guard();
        let mut changed = self.inner.instances_changed.subscribe();
        self.accepted.clear();
        let (sender, receiver) = mpsc::channel(64);
        self.inner.routing.write().expect("routing").session_cancel = Some(cancel.clone());
        let request = self
            .context(cancel.clone())
            .request(ReceiverStream::new(receiver))?;
        let mut rpc = self.service.clone();
        let connect = async move { rpc.connect(request).await };
        tokio::pin!(connect);
        let connection_id = self.inner.authentication.connected();
        self.inner.routing.write().expect("routing").connected = true;
        let _connection = ConnectionGuard {
            cache: self.inner.authentication.clone(),
            id: connection_id,
        };
        tracing::info!("Interconnect session started");
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(connection_closed()),
                ended = &mut connect => return session_ended(ended),
                result = self.reconcile(&sender, &cancel) => result?,
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(connection_closed()),
                ended = &mut connect => return session_ended(ended),
                _ = changed.changed() => (),
            }
        }
    }

    async fn run_sessions(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<(), OperationError> {
        loop {
            let mut changed = self.inner.instances_changed.subscribe();
            while self
                .inner
                .routing
                .read()
                .expect("routing")
                .instances
                .is_none()
            {
                tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => return Ok(()),
                    _ = self.inner.closed.cancelled() => return Ok(()),
                    _ = changed.changed() => (),
                }
            }
            let closed = self.inner.closed.clone();
            let outcome = tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Ok(()),
                _ = closed.cancelled() => return Ok(()),
                result = self.session() => result,
            };
            self.inner.authentication.disconnected();
            self.inner.routing.write().expect("routing").connected = false;
            match outcome {
                Err(error)
                    if !matches!(
                        error.code,
                        ErrorCode::Unavailable | ErrorCode::ResourceExhausted
                    ) =>
                {
                    tracing::error!(%error, "Interconnect session failed; not retrying");
                    return Err(error);
                }
                Err(error) => {
                    tracing::warn!(%error, "Interconnect session lost; reconnecting in 1s")
                }
                Ok(()) => tracing::warn!("Interconnect session ended; reconnecting in 1s"),
            }
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Ok(()),
                _ = self.inner.closed.cancelled() => return Ok(()),
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => (),
            }
        }
    }
    pub async fn run(mut self, cancellation: CancellationToken) -> Result<(), OperationError> {
        let result = self.run_sessions(&cancellation).await;
        self.inner.stop();
        self.inner.tasks.close();
        self.inner.tasks.wait().await;
        result
    }

    /// Serve the local proxy through the tunnel assigned by Core.
    /// Cancellation stops the listener, Interconnect session, and embedded connector together.
    pub async fn run_with_tunnel(
        self,
        cancellation: CancellationToken,
    ) -> Result<(), OperationError> {
        self.run_with_connector(cancellation, |config, cancel| {
            let connector = cloudflared::Connector::start(config, cancel)?;
            let stop = cancel.clone();
            Ok(Box::pin(async move { connector.run(&stop).await }))
        })
        .await
    }

    async fn run_with_connector(
        self,
        cancellation: CancellationToken,
        start: impl FnOnce(
            cloudflared::ConnectorConfig,
            &CancellationToken,
        ) -> Result<
            futures_util::future::BoxFuture<'static, Result<(), cloudflared::ConnectorError>>,
            cloudflared::ConnectorError,
        >,
    ) -> Result<(), OperationError> {
        use axum::{extract::ConnectInfo, middleware};
        use std::net::SocketAddr;

        let stop = CancellationToken::new();
        let _guard = stop.clone().drop_guard();
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| OperationError::new(ErrorCode::Unavailable, "proxy_listener_failed"))?;
        let address = listener
            .local_addr()
            .map_err(|_| OperationError::new(ErrorCode::Unavailable, "proxy_listener_failed"))?;
        let mut rpc = self.service.clone();
        let request = self.context(stop.child_token()).request(())?;
        let tunnel = tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Ok(()),
            _ = self.inner.closed.cancelled() => return Ok(()),
            tunnel = rpc.get_tunnel(request) => tunnel.map_err(OperationError::from)?.into_inner(),
        };
        let proxy = Proxy {
            inner: self.inner.clone(),
            client: self.service.clone(),
        };
        let router = proxy.router().layer(middleware::from_fn(
            |ConnectInfo(peer): ConnectInfo<SocketAddr>,
             mut request: axum::extract::Request,
             next: middleware::Next| async move {
                request
                    .extensions_mut()
                    .insert(waymark_http::TunnelRequest { peer });
                next.run(request).await
            },
        ));
        let connector = start(
            cloudflared::ConnectorConfig {
                token: tunnel.token,
                service: format!("http://{address}"),
            },
            &stop,
        )
        .map_err(connector_error)?;
        let server = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(stop.clone().cancelled_owned())
        .into_future();
        let client = self.run(stop.clone());
        tokio::pin!(connector, server, client);
        enum Completed {
            Cancelled,
            Client(Result<(), OperationError>),
            Server(std::io::Result<()>),
            Connector(Result<(), cloudflared::ConnectorError>),
        }
        let completed = tokio::select! {
            biased;
            _ = cancellation.cancelled() => Completed::Cancelled,
            result = &mut client => Completed::Client(result),
            result = &mut server => Completed::Server(result),
            result = &mut connector => Completed::Connector(result),
        };
        stop.cancel();
        match completed {
            Completed::Cancelled => {
                let (client, server, connector) = tokio::join!(client, server, connector);
                client?;
                server.map_err(|_| {
                    OperationError::new(ErrorCode::Unavailable, "proxy_listener_failed")
                })?;
                connector.map_err(connector_error)
            }
            Completed::Client(result) => {
                let (_, _) = tokio::join!(server, connector);
                result
            }
            Completed::Server(result) => {
                let (_, _) = tokio::join!(client, connector);
                result.map_err(|_| {
                    OperationError::new(ErrorCode::Unavailable, "proxy_listener_failed")
                })
            }
            Completed::Connector(result) => {
                let (_, _) = tokio::join!(client, server);
                result.map_err(connector_error)?;
                Err(OperationError::new(
                    ErrorCode::Unavailable,
                    "tunnel_stopped",
                ))
            }
        }
    }
}

fn connection_closed() -> OperationError {
    OperationError::new(ErrorCode::Unavailable, "connection_closed")
}

/// Core rejected this hostname's registration; other hostnames continue.
fn is_registration_rejected(error: &OperationError) -> bool {
    matches!(
        error.code,
        ErrorCode::AlreadyExists | ErrorCode::InvalidArgument | ErrorCode::FailedPrecondition
    )
}

/// Log each route Core newly refused, once until its refusal changes.
fn log_refused_routes(
    previous: &BTreeMap<String, OperationError>,
    next: &BTreeMap<String, OperationError>,
) {
    for (label, error) in next {
        if previous.get(label) != Some(error) {
            tracing::warn!(label, reason = %error.reason, "Core refused the route");
        }
    }
}

/// Core answers `Connect` only when the session ends.
fn session_ended(ended: Result<tonic::Response<()>, tonic::Status>) -> Result<(), OperationError> {
    match ended {
        Ok(_) => Err(connection_closed()),
        Err(status) => Err(OperationError::from(status)),
    }
}

fn connector_error(error: cloudflared::ConnectorError) -> OperationError {
    OperationError::new(ErrorCode::Unavailable, format!("tunnel_connector: {error}"))
}

impl Drop for InterconnectClient {
    fn drop(&mut self) {
        self.inner.stop();
    }
}

/// Ends the authentication cache's connection when the session ends.
struct ConnectionGuard {
    cache: Arc<crate::authentication::AuthenticationCache>,
    id: u64,
}
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.cache.disconnected_from(self.id);
    }
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
#[path = "tests/tunnel.rs"]
mod tests;
