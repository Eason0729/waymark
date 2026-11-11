use crate::{
    ApplicationInstance, ApplicationSource, Inner, Proxy, RateLimiter, RoutingTable,
    local_backends::{self, ServiceBackends},
    rebuild_forwarding,
};
use futures_util::StreamExt;
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use waymark_protocol::{
    CallContext, ErrorCode, InstallationAccessToken, OperationError, interconnect::*,
};
pub struct InterconnectClient {
    service: waymark_interconnect::InterconnectClient,
    inner: Arc<Inner>,
    routes: BTreeMap<String, Route>,
    configurations: BTreeMap<String, Vec<crate::ServiceRoute>>,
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
                routes: BTreeMap::new(),
                configurations: BTreeMap::new(),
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

    /// Register every local hostname with Core, then rebuild forwarding and report activity.
    async fn reconcile(
        &mut self,
        sender: &mpsc::Sender<ClientEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), OperationError> {
        let instances_version = *self.inner.instances_changed.borrow();
        let services = local_backends::service_backends(&self.observed_instances()?)?;
        let mut registration_errors = BTreeMap::new();
        for (hostname, routes) in &services {
            match self.register(hostname, routes, cancel).await {
                Err(error) if is_registration_rejected(&error) => {
                    registration_errors.insert(hostname.clone(), error);
                }
                result => result?,
            }
        }
        {
            let mut routing = self.inner.routing.write().expect("routing");
            // An RPC response for an older inventory must not reject a newly attached command.
            if *self.inner.instances_changed.borrow() == instances_version {
                routing.registration_errors = registration_errors;
            }
        }
        rebuild_forwarding(&self.inner, &self.routes, &self.configurations)?;
        self.send_activity(sender, &services).await
    }

    /// Add the hostname's route, or update it when its paths or service routes changed.
    async fn register(
        &mut self,
        hostname: &str,
        routes: &[ServiceBackends],
        cancel: &CancellationToken,
    ) -> Result<(), OperationError> {
        let paths: Vec<_> = routes.iter().map(|r| r.route.path.clone()).collect();
        let configuration: Vec<_> = routes.iter().map(|r| r.route.clone()).collect();
        let record = self
            .routes
            .values()
            .find(|r| r.hostname == hostname)
            .cloned();
        let result = match record {
            None => {
                let request = self.context(cancel.clone()).request(AddRouteRequest {
                    hostname: hostname.to_owned(),
                    paths,
                })?;
                self.service.add_route(request).await
            }
            Some(route)
                if route.paths != paths
                    || self.configurations.get(hostname) != Some(&configuration) =>
            {
                let request = self.context(cancel.clone()).request(UpdateRouteRequest {
                    id: route.id,
                    paths,
                })?;
                self.service.update_route(request).await
            }
            _ => return Ok(()),
        };
        let route = result.map_err(route_error)?.into_inner();
        self.configurations
            .insert(hostname.to_owned(), configuration);
        self.routes.insert(route.id.clone(), route);
        Ok(())
    }

    /// Report each route as active while a local backend serves its hostname.
    async fn send_activity(
        &self,
        sender: &mpsc::Sender<ClientEvent>,
        services: &BTreeMap<String, Vec<ServiceBackends>>,
    ) -> Result<(), OperationError> {
        for route in self.routes.values() {
            let activity = Activity {
                id: route.id.clone(),
                active: services.contains_key(&route.hostname),
            };
            let event = ClientEvent {
                event: Some(client_event::Event::Activity(activity)),
            };
            sender.send(event).await.map_err(|_| connection_closed())?;
        }
        Ok(())
    }

    /// One Interconnect session: open, receive `State`, then serve route events and
    /// local instance changes until the session ends.
    async fn session(&mut self) -> Result<(), OperationError> {
        let cancel = self.inner.closed.child_token();
        let _guard = cancel.clone().drop_guard();
        let mut changed = self.inner.instances_changed.subscribe();
        let local = local_backends::service_backends(&self.observed_instances()?)?;
        let (sender, receiver) = mpsc::channel(64);
        sender
            .send(self.open_event(&local))
            .await
            .expect("open queue");
        self.inner.routing.write().expect("routing").session_cancel = Some(cancel.clone());
        let mut events = self.connect(receiver, &cancel).await?;
        let state = receive_state(&mut events, &cancel).await?;
        self.routes = state
            .routes
            .into_iter()
            .map(|r| (r.id.clone(), r))
            .collect();
        rebuild_forwarding(&self.inner, &self.routes, &self.configurations)?;
        let connection_id = self.inner.authentication.connected();
        self.inner.routing.write().expect("routing").connected = true;
        let (notifications, receiver) = mpsc::channel(64);
        let relay_error = Arc::new(std::sync::Mutex::new(None));
        let guard = ConnectionGuard {
            cache: self.inner.authentication.clone(),
            id: connection_id,
            cancel: cancel.clone(),
        };
        let relay_failed = relay_error.clone();
        self.inner.tasks.spawn(async move {
            if let Err(error) = relay_server_events(events, notifications, guard).await {
                *relay_failed.lock().expect("connection error") = Some(error);
            }
        });
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(connection_closed()),
            result = self.serve_session(sender, receiver, &cancel, &mut changed) => result,
        };
        let error = relay_error.lock().expect("connection error").take();
        error.map_or(result, Err)
    }

    /// `Open` lists the known routes whose hostname still has a local backend.
    fn open_event(&self, local: &BTreeMap<String, Vec<ServiceBackends>>) -> ClientEvent {
        let active_ids = self
            .routes
            .values()
            .filter(|r| local.contains_key(&r.hostname))
            .map(|r| r.id.clone())
            .collect();
        ClientEvent {
            event: Some(client_event::Event::Open(Open { active_ids })),
        }
    }

    async fn connect(
        &mut self,
        receiver: mpsc::Receiver<ClientEvent>,
        cancel: &CancellationToken,
    ) -> Result<tonic::Streaming<ServerEvent>, OperationError> {
        let request = self
            .context(cancel.clone())
            .request(ReceiverStream::new(receiver))?;
        let response = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(connection_closed()),
            response = self.service.connect(request) => response,
        };
        Ok(response.map_err(OperationError::from)?.into_inner())
    }

    async fn serve_session(
        &mut self,
        sender: mpsc::Sender<ClientEvent>,
        mut events: mpsc::Receiver<ServerEvent>,
        cancel: &CancellationToken,
        changed: &mut tokio::sync::watch::Receiver<u64>,
    ) -> Result<(), OperationError> {
        self.reconcile(&sender, cancel).await?;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(connection_closed()),
                event = events.recv() => {
                    self.apply_route_event(event.ok_or_else(connection_closed)?)?;
                }
                _ = changed.changed() => self.reconcile(&sender, cancel).await?,
            }
        }
    }

    fn apply_route_event(&mut self, event: ServerEvent) -> Result<(), OperationError> {
        match event.event {
            Some(server_event::Event::Changed(route)) => {
                self.routes.insert(route.id.clone(), route);
            }
            Some(server_event::Event::Deleted(deleted)) => {
                self.routes.remove(&deleted.id);
            }
            _ => {
                return Err(OperationError::new(
                    ErrorCode::InvalidArgument,
                    "unexpected_state",
                ));
            }
        }
        rebuild_forwarding(&self.inner, &self.routes, &self.configurations)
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
            if let Err(error) = outcome
                && !matches!(
                    error.code,
                    ErrorCode::Unavailable | ErrorCode::ResourceExhausted
                )
            {
                return Err(error);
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
            let mut connector = cloudflared::Connector::start(config, cancel)?;
            Ok(Box::pin(async move { connector.wait().await }))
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

/// A route that Core no longer knows means this session's view is stale.
fn route_error(status: tonic::Status) -> OperationError {
    if status.code() == tonic::Code::NotFound {
        OperationError::new(ErrorCode::Unavailable, "route_state_changed")
    } else {
        OperationError::from(status)
    }
}

/// The first server event of an Interconnect session must be `State`.
async fn receive_state(
    events: &mut tonic::Streaming<ServerEvent>,
    cancel: &CancellationToken,
) -> Result<State, OperationError> {
    let first = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(connection_closed()),
        event = events.next() => event,
    };
    let first = first
        .ok_or_else(connection_closed)?
        .map_err(OperationError::from)?;
    let Some(server_event::Event::State(state)) = first.event else {
        return Err(OperationError::new(
            ErrorCode::InvalidArgument,
            "state_required",
        ));
    };
    Ok(state)
}

/// Relay server events to the session until the stream ends.
/// Authentication changes go straight to the cache; a full queue ends the session.
async fn relay_server_events(
    mut events: tonic::Streaming<ServerEvent>,
    notifications: mpsc::Sender<ServerEvent>,
    guard: ConnectionGuard,
) -> Result<(), OperationError> {
    loop {
        let event = tokio::select! {
            biased;
            _ = guard.cancel.cancelled() => return Ok(()),
            event = events.next() => event,
        };
        let event = match event {
            Some(Ok(event)) => event,
            Some(Err(error)) => return Err(OperationError::from(error)),
            None => return Ok(()),
        };
        if matches!(
            event.event,
            Some(server_event::Event::AuthenticationChanged(()))
        ) {
            guard.cache.invalidate_from(guard.id);
        } else if notifications.try_send(event).is_err() {
            return Err(OperationError::new(
                ErrorCode::ResourceExhausted,
                "notification_overflow",
            ));
        }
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

struct ConnectionGuard {
    cache: Arc<crate::authentication::AuthenticationCache>,
    id: u64,
    cancel: CancellationToken,
}
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.cache.disconnected_from(self.id);
        self.cancel.cancel();
    }
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
#[path = "tests/tunnel.rs"]
mod tests;
