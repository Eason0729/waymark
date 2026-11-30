use crate::protocol::{CallContext, ErrorCode, OperationError, *};
use crate::proxy::{
    ApplicationSource, Inner, Proxy, RoutingTable, local_backends::ServiceBackendsByLabel,
    rebuild_forwarding,
};
use crate::rate_limit::RateLimiter;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
pub struct ProxyRunner {
    connector: crate::interconnect::Connector,
    inner: Arc<Inner>,
    /// Labels Core accepted from this runner in the current session.
    accepted: BTreeSet<String>,
}
impl ProxyRunner {
    pub fn new(
        connector: impl Into<crate::interconnect::Connector>,
        limiter: RateLimiter,
        config: crate::proxy::ProxyConfig,
    ) -> Result<(Self, Proxy, ApplicationSource), OperationError> {
        crate::protocol::validation::hostname(&config.management_hostname)?;
        if !config.management_hostname.contains('.') {
            return Err(OperationError::new(
                ErrorCode::InvalidArgument,
                "hostname_invalid",
            ));
        }
        let (instances_changed, _) = tokio::sync::watch::channel(0);
        let (routing_changed, _) = tokio::sync::watch::channel(0);
        let inner = Arc::new(Inner {
            routing: std::sync::RwLock::new(RoutingTable::default()),
            tasks: TaskTracker::new(),
            instances_changed,
            routing_changed,
            closed: CancellationToken::new(),
            limiter,
            config,
            authentication: Arc::new(crate::proxy::authentication::AuthenticationCache::default()),
        });
        Ok((
            Self {
                connector: connector.into(),
                inner: inner.clone(),
                accepted: BTreeSet::new(),
            },
            Proxy {
                inner: inner.clone(),
            },
            ApplicationSource(inner),
        ))
    }
    /// The proxy of an Edge or Devkit installation: it reaches Core through Interconnect and
    /// treats Core's host as the management hostname.
    pub fn for_installation(
        installation: crate::interconnect::installation::Installation,
    ) -> Result<(Self, Proxy, ApplicationSource), OperationError> {
        let management_hostname = installation
            .core_url()
            .host_str()
            .expect("validated Core origin")
            .to_owned();
        Self::new(
            crate::interconnect::Connector::for_installation(installation)?,
            RateLimiter::default(),
            crate::proxy::ProxyConfig {
                management_hostname,
            },
        )
    }
    /// Local application instances, unless discovery was invalidated.
    fn observed_services(&self) -> Result<ServiceBackendsByLabel, OperationError> {
        self.inner
            .routing
            .read()
            .expect("routing")
            .services
            .clone()
            .ok_or_else(|| OperationError::new(ErrorCode::Unavailable, "observation_lost"))
    }

    /// Add a route for every local label, rebuild forwarding, then report the active labels.
    async fn reconcile(
        &mut self,
        rpc: &mut crate::interconnect::RpcClient,
        sender: &mpsc::Sender<Labels>,
        cancel: &CancellationToken,
    ) -> Result<(), OperationError> {
        let instances_version = *self.inner.instances_changed.borrow();
        let services = self.observed_services()?;
        // A label without local backends may be deleted by an administrator; add it again later.
        self.accepted.retain(|label| services.contains_key(label));
        let mut refused_routes = BTreeMap::new();
        for label in services.keys() {
            match self.add_route(rpc, label, cancel).await {
                Err(error) if is_route_refused(&error) => {
                    refused_routes.insert(label.clone(), error);
                }
                result => result?,
            }
        }
        {
            let mut routing = self.inner.routing.write().expect("routing");
            // An RPC response for an older inventory must not reject a newly attached command.
            if *self.inner.instances_changed.borrow() == instances_version {
                log_refused_routes(&routing.refused_routes, &refused_routes);
                routing.refused_routes = refused_routes;
            }
        }
        rebuild_forwarding(&self.inner, &self.accepted);
        self.report_labels(sender, &services).await
    }

    async fn add_route(
        &mut self,
        rpc: &mut crate::interconnect::RpcClient,
        label: &str,
        cancel: &CancellationToken,
    ) -> Result<(), OperationError> {
        if self.accepted.contains(label) {
            return Ok(());
        }
        let request = call_context(cancel.clone()).request(Route {
            label: label.to_owned(),
        });
        rpc.add_route(request).await.map_err(OperationError::from)?;
        self.accepted.insert(label.to_owned());
        Ok(())
    }

    /// Report the accepted labels that a local backend serves.
    async fn report_labels(
        &self,
        sender: &mpsc::Sender<Labels>,
        services: &ServiceBackendsByLabel,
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
    async fn session(
        &mut self,
        initial: Option<crate::interconnect::Connection>,
    ) -> Result<(), OperationError> {
        let cancel = self.inner.closed.child_token();
        let _guard = cancel.clone().drop_guard();
        let mut changed = self.inner.instances_changed.subscribe();
        self.accepted.clear();
        let (sender, receiver) = mpsc::channel(64);
        self.inner.routing.write().expect("routing").session_cancel = Some(cancel.clone());
        let connection = match initial {
            Some(connection) => connection,
            None => tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(connection_closed()),
                result = self.connector.open() => result?,
            },
        };
        let _close_transport = connection.closed.clone().drop_guard();
        if connection.closed.is_cancelled() {
            return Err(connection_closed());
        }
        let closed = connection.closed.cancelled_owned();
        tokio::pin!(closed);
        let mut service = connection.client;
        let request = call_context(cancel.clone()).request(ReceiverStream::new(receiver));
        let mut rpc = service.clone();
        let connect = async move { rpc.connect(request).await };
        tokio::pin!(connect);
        let connection_id = self.inner.authentication.connected(service.clone());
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
                () = &mut closed => return Err(connection_closed()),
                ended = &mut connect => return session_ended(ended),
                result = self.reconcile(&mut service, &sender, &cancel) => result?,
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(connection_closed()),
                () = &mut closed => return Err(connection_closed()),
                ended = &mut connect => return session_ended(ended),
                _ = changed.changed() => (),
            }
        }
    }

    async fn run_sessions(
        &mut self,
        cancellation: &CancellationToken,
        mut initial: Option<crate::interconnect::Connection>,
    ) -> Result<(), OperationError> {
        loop {
            let mut changed = self.inner.instances_changed.subscribe();
            while self
                .inner
                .routing
                .read()
                .expect("routing")
                .services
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
                result = self.session(initial.take()) => result,
            };
            self.inner.authentication.disconnected();
            self.inner.routing.write().expect("routing").connected = false;
            match outcome {
                Err(error) if !error.is_transient() => {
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
                _ = tokio::time::sleep(crate::interconnect::RETRY_DELAY) => (),
            }
        }
    }
    pub async fn run(self, cancellation: CancellationToken) -> Result<(), OperationError> {
        self.run_from(cancellation, None).await
    }

    async fn run_from(
        mut self,
        cancellation: CancellationToken,
        initial: Option<crate::interconnect::Connection>,
    ) -> Result<(), OperationError> {
        let result = self.run_sessions(&cancellation, initial).await;
        self.inner.stop();
        self.inner.tasks.close();
        self.inner.tasks.wait().await;
        result
    }

    /// Serve the local proxy through the tunnel assigned by Core, asking for the tunnel again
    /// while that fails transiently. Cancellation stops the listener, Interconnect session, and
    /// embedded connector together.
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
        let (this, stop_ref) = (&self, &stop);
        let request = crate::interconnect::retry_transient(&cancellation, "tunnel request", || {
            this.open_with_tunnel(stop_ref)
        });
        let opened = tokio::select! {
            biased;
            _ = self.inner.closed.cancelled() => None,
            result = request => result.transpose()?,
        };
        let Some((connection, tunnel)) = opened else {
            return Ok(());
        };
        let proxy = Proxy {
            inner: self.inner.clone(),
        };
        let router = proxy.router().layer(middleware::from_fn(
            |ConnectInfo(peer): ConnectInfo<SocketAddr>,
             mut request: axum::extract::Request,
             next: middleware::Next| async move {
                request
                    .extensions_mut()
                    .insert(crate::rate_limit::TunnelRequest { peer });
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
        let runner = self.run_from(stop.clone(), Some(connection));
        tokio::pin!(connector, server, runner);
        enum Completed {
            Cancelled,
            Runner(Result<(), OperationError>),
            Server(std::io::Result<()>),
            Connector(Result<(), cloudflared::ConnectorError>),
        }
        let completed = tokio::select! {
            biased;
            _ = cancellation.cancelled() => Completed::Cancelled,
            result = &mut runner => Completed::Runner(result),
            result = &mut server => Completed::Server(result),
            result = &mut connector => Completed::Connector(result),
        };
        stop.cancel();
        match completed {
            Completed::Cancelled => {
                let (runner, server, connector) = tokio::join!(runner, server, connector);
                runner?;
                server.map_err(|_| {
                    OperationError::new(ErrorCode::Unavailable, "proxy_listener_failed")
                })?;
                connector.map_err(connector_error)
            }
            Completed::Runner(result) => {
                let (_, _) = tokio::join!(server, connector);
                result
            }
            Completed::Server(result) => {
                let (_, _) = tokio::join!(runner, connector);
                result.map_err(|_| {
                    OperationError::new(ErrorCode::Unavailable, "proxy_listener_failed")
                })
            }
            Completed::Connector(result) => {
                let (_, _) = tokio::join!(runner, server);
                result.map_err(connector_error)?;
                Err(OperationError::new(
                    ErrorCode::Unavailable,
                    "tunnel_stopped",
                ))
            }
        }
    }
    async fn open_with_tunnel(
        &self,
        stop: &CancellationToken,
    ) -> Result<(crate::interconnect::Connection, Tunnel), OperationError> {
        let mut connection = self.connector.open().await?;
        let request = call_context(stop.child_token()).request(());
        let tunnel = connection.client.get_tunnel(request).await?.into_inner();
        Ok((connection, tunnel))
    }
}

fn call_context(cancellation: CancellationToken) -> CallContext {
    let mut context = CallContext::anonymous();
    context.cancellation = cancellation;
    context
}

fn connection_closed() -> OperationError {
    OperationError::new(ErrorCode::Unavailable, "connection_closed")
}

/// Core refused this hostname's route; other hostnames continue.
fn is_route_refused(error: &OperationError) -> bool {
    matches!(
        error.code,
        ErrorCode::AlreadyExists | ErrorCode::InvalidArgument | ErrorCode::FailedPrecondition
    )
}

/// Log each route newly refused, once until its refusal changes.
pub(super) fn log_refused_routes(
    previous: &BTreeMap<String, OperationError>,
    next: &BTreeMap<String, OperationError>,
) {
    for (label, error) in next {
        if previous.get(label) != Some(error) {
            tracing::warn!(label, reason = %error.reason, "Route rejected");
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

impl Drop for ProxyRunner {
    fn drop(&mut self) {
        self.inner.stop();
    }
}

/// Ends the authentication cache's connection when the session ends.
struct ConnectionGuard {
    cache: Arc<crate::proxy::authentication::AuthenticationCache>,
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
