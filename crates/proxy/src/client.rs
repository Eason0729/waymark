use crate::{ApplicationSource, Inner, Proxy, RateLimiter, RoutingState, project, source};
use futures_util::StreamExt;
use std::{collections::BTreeMap, sync::Arc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use waymark_protocol::{
    CallContext, ErrorCode, InstallationCredential, OperationError, interconnect::*,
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
        credential: InstallationCredential,
        limiter: RateLimiter,
        config: crate::ProxyConfig,
    ) -> Result<(Self, Proxy, ApplicationSource), OperationError> {
        waymark_protocol::validation::hostname(&config.core_hostname)?;
        let (changed, _) = tokio::sync::watch::channel(0);
        let inner = Arc::new(Inner {
            state: std::sync::RwLock::new(RoutingState::default()),
            tasks: TaskTracker::new(),
            changed,
            routing_changed: tokio::sync::watch::channel(0).0,
            closed: CancellationToken::new(),
            credential,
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
            credential: Some(self.inner.credential.access_token.clone()),
            cancellation: cancel,
        }
    }
    async fn reconcile(
        &mut self,
        sender: &tokio::sync::mpsc::Sender<ClientEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), OperationError> {
        let inventory_version = *self.inner.changed.borrow();
        let instances = self
            .inner
            .state
            .read()
            .expect("routing")
            .instances
            .clone()
            .ok_or_else(|| OperationError::new(ErrorCode::Unavailable, "observation_lost"))?;
        let services = source::services(&instances)?;
        let mut registration_errors = BTreeMap::new();
        for (hostname, routes) in &services {
            let paths: Vec<_> = routes.iter().map(|r| r.route.path.clone()).collect();
            let configuration: Vec<_> = routes.iter().map(|r| r.route.clone()).collect();
            let record = self
                .routes
                .values()
                .find(|r| r.hostname == *hostname)
                .cloned();
            let result = match record {
                None => {
                    self.service
                        .add_route(self.context(cancel.clone()).request(AddRouteRequest {
                            hostname: hostname.clone(),
                            paths,
                        })?)
                        .await
                }
                Some(route)
                    if route.paths != paths
                        || self.configurations.get(hostname) != Some(&configuration) =>
                {
                    self.service
                        .update_route(self.context(cancel.clone()).request(UpdateRouteRequest {
                            id: route.id,
                            paths,
                        })?)
                        .await
                }
                _ => continue,
            };
            let result = result.map_err(|error| {
                if error.code() == tonic::Code::NotFound {
                    OperationError::new(ErrorCode::Unavailable, "route_state_changed")
                } else {
                    OperationError::from(error)
                }
            });
            let route = match result {
                Ok(route) => route.into_inner(),
                Err(error)
                    if matches!(
                        error.code,
                        ErrorCode::AlreadyExists
                            | ErrorCode::InvalidArgument
                            | ErrorCode::FailedPrecondition
                    ) =>
                {
                    registration_errors.insert(hostname.clone(), error);
                    continue;
                }
                Err(error) => return Err(error),
            };
            self.configurations.insert(hostname.clone(), configuration);
            self.routes.insert(route.id.clone(), route);
        }
        {
            let mut state = self.inner.state.write().expect("routing");
            // An RPC response for an older inventory must not reject a newly attached command.
            if *self.inner.changed.borrow() == inventory_version {
                state.registration_errors = registration_errors;
            }
        }
        project(&self.inner, &self.routes, &self.configurations)?;
        for route in self.routes.values() {
            sender
                .send(ClientEvent {
                    event: Some(client_event::Event::Activity(Activity {
                        id: route.id.clone(),
                        active: services.contains_key(&route.hostname),
                    })),
                })
                .await
                .map_err(|_| OperationError::new(ErrorCode::Unavailable, "connection_closed"))?;
        }
        Ok(())
    }
    async fn session(&mut self) -> Result<(), OperationError> {
        let cancel = self.inner.closed.child_token();
        let _guard = cancel.clone().drop_guard();
        let mut changed = self.inner.changed.subscribe();
        let instances = self
            .inner
            .state
            .read()
            .expect("routing")
            .instances
            .clone()
            .ok_or_else(|| OperationError::new(ErrorCode::Unavailable, "observation_lost"))?;
        let local = source::services(&instances)?;
        let (sender, receiver) = tokio::sync::mpsc::channel(64);
        sender
            .send(ClientEvent {
                event: Some(client_event::Event::Open(Open {
                    active_ids: self
                        .routes
                        .values()
                        .filter(|r| local.contains_key(&r.hostname))
                        .map(|r| r.id.clone())
                        .collect(),
                })),
            })
            .await
            .expect("open queue");
        self.inner.state.write().expect("routing").session_cancel = Some(cancel.clone());
        let request = self
            .context(cancel.clone())
            .request(ReceiverStream::new(receiver))?;
        let mut events = tokio::select! {
            biased;
            _=cancel.cancelled()=>return Err(OperationError::new(ErrorCode::Unavailable,"connection_closed")),
            output=self.service.connect(request)=>output,
        }
        .map_err(OperationError::from)?
        .into_inner();
        let first = tokio::select! {
            biased;
            _=cancel.cancelled()=>return Err(OperationError::new(ErrorCode::Unavailable,"connection_closed")),
            event=events.next()=>event,
        }
        .ok_or_else(|| OperationError::new(ErrorCode::Unavailable, "connection_closed"))?
        .map_err(OperationError::from)?;
        let Some(server_event::Event::State(state)) = first.event else {
            return Err(OperationError::new(
                ErrorCode::InvalidArgument,
                "state_required",
            ));
        };
        self.routes = state
            .routes
            .into_iter()
            .map(|r| (r.id.clone(), r))
            .collect();
        project(&self.inner, &self.routes, &self.configurations)?;
        let connection_id = self.inner.authentication.connected();
        self.inner.state.write().expect("routing").connected = true;
        let (notifications, receiver) = tokio::sync::mpsc::channel(64);
        let terminal = Arc::new(std::sync::Mutex::new(None));
        let output_error = terminal.clone();
        let guard = ConnectionGuard {
            cache: self.inner.authentication.clone(),
            id: connection_id,
            cancel: cancel.clone(),
        };
        self.inner.tasks.spawn(async move {
            let guard=guard;
            loop {
                let event=tokio::select! {
                    biased;
                    _=guard.cancel.cancelled()=>return,
                    event=events.next()=>match event {
                        Some(Ok(event))=>event,
                        Some(Err(error))=>{*output_error.lock().expect("connection error")=Some(OperationError::from(error));return;},
                        None=>return,
                    },
                };
                if matches!(event.event,Some(server_event::Event::AuthenticationChanged(()))) {
                    guard.cache.invalidate_from(guard.id);
                } else if notifications.try_send(event).is_err() {
                    *output_error.lock().expect("connection error")=Some(OperationError::new(ErrorCode::ResourceExhausted,"notification_overflow"));
                    return;
                }
            }
        });
        let result = tokio::select! {
            biased;
            _=cancel.cancelled()=>Err(OperationError::new(ErrorCode::Unavailable,"connection_closed")),
            result=self.serve_session(sender, receiver, &cancel, &mut changed)=>result,
        };
        let error = terminal.lock().expect("connection error").take();
        error.map_or(result, Err)
    }
    async fn serve_session(
        &mut self,
        sender: tokio::sync::mpsc::Sender<ClientEvent>,
        mut events: tokio::sync::mpsc::Receiver<ServerEvent>,
        cancel: &CancellationToken,
        changed: &mut tokio::sync::watch::Receiver<u64>,
    ) -> Result<(), OperationError> {
        self.reconcile(&sender, cancel).await?;
        loop {
            tokio::select! {
                biased;
                _=cancel.cancelled()=>return Err(OperationError::new(ErrorCode::Unavailable,"connection_closed")),
                event=events.recv()=>self.apply_event(event.ok_or_else(||OperationError::new(ErrorCode::Unavailable,"connection_closed"))?)?,
                _=changed.changed()=>self.reconcile(&sender,cancel).await?,
            }
        }
    }
    fn apply_event(&mut self, event: ServerEvent) -> Result<(), OperationError> {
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
        project(&self.inner, &self.routes, &self.configurations)?;
        Ok(())
    }
    async fn run_sessions(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<(), OperationError> {
        loop {
            let mut changed = self.inner.changed.subscribe();
            while self
                .inner
                .state
                .read()
                .expect("routing")
                .instances
                .is_none()
            {
                tokio::select! {
                    biased;
                    _=cancellation.cancelled()=>return Ok(()),
                    _=self.inner.closed.cancelled()=>return Ok(()),
                    _=changed.changed()=>(),
                }
            }
            let closed = self.inner.closed.clone();
            let outcome = tokio::select! {
                biased;
                _=cancellation.cancelled()=>return Ok(()),
                _=closed.cancelled()=>return Ok(()),
                result=self.session()=>result,
            };
            self.inner.authentication.disconnected();
            self.inner.state.write().expect("routing").connected = false;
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
                _=cancellation.cancelled()=>return Ok(()),
                _=self.inner.closed.cancelled()=>return Ok(()),
                _=tokio::time::sleep(std::time::Duration::from_secs(1))=>(),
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
            _=cancellation.cancelled()=>return Ok(()),
            _=self.inner.closed.cancelled()=>return Ok(()),
            tunnel=rpc.get_tunnel(request)=>tunnel.map_err(OperationError::from)?.into_inner(),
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
            _=cancellation.cancelled()=>Completed::Cancelled,
            result=&mut client=>Completed::Client(result),
            result=&mut server=>Completed::Server(result),
            result=&mut connector=>Completed::Connector(result),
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

#[cfg(test)]
#[path = "tests/tunnel.rs"]
mod tests;
