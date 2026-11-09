//! Shared proxy routing and the Interconnect API client.
mod authentication;
mod authorization;
mod backend;
mod client;
mod forwarding;
mod source;
mod streaming;
pub use authorization::Authorization;
use axum::body::Body;
pub use backend::{BackendConnector, BackendIo, BackendRef};
pub use client::InterconnectClient;
use http::{Request, Response, StatusCode};
pub use source::{ApplicationInstance, ApplicationSource, Service};
use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
};
use tokio::sync::watch;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
/// Management hostname for browser login and MCP authorization-server discovery.
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub core_hostname: String,
}
pub use waymark_http::{RateLimitConfig, RateLimiter};
use waymark_protocol::InstallationCredential;
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServiceRoute {
    pub path: String,
    pub authorization: Authorization,
}
#[derive(Default)]
struct RoutingState {
    forwarding: BTreeMap<(String, String), Arc<forwarding::Forwarding>>,
    registration_errors: BTreeMap<String, waymark_protocol::OperationError>,
    instances: Option<BTreeMap<String, ApplicationInstance>>,
    session_cancel: Option<CancellationToken>,
    connected: bool,
    stopped: bool,
}
struct Inner {
    state: RwLock<RoutingState>,
    tasks: TaskTracker,
    changed: watch::Sender<u64>,
    routing_changed: watch::Sender<u64>,
    closed: CancellationToken,
    credential: InstallationCredential,
    limiter: RateLimiter,
    config: ProxyConfig,
    authentication: Arc<authentication::AuthenticationCache>,
}
impl Inner {
    fn stop(&self) {
        let mut state = self.state.write().expect("routing");
        state.stopped = true;
        state.connected = false;
        if let Some(cancel) = &state.session_cancel {
            cancel.cancel();
        }
        for f in state.forwarding.values() {
            f.cancel.cancel();
        }
        state.forwarding.clear();
        self.authentication.disconnected();
        self.closed.cancel();
        self.changed.send_modify(|v| *v += 1);
        self.routing_changed.send_modify(|v| *v += 1);
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        self.stop();
    }
}
#[derive(Clone)]
pub struct Proxy {
    inner: Arc<Inner>,
    client: waymark_interconnect::InterconnectClient,
}
impl Proxy {
    /// Wait until Core has accepted these services and the local proxy can forward them.
    pub async fn wait_for_services(
        &self,
        services: &[Service],
    ) -> Result<(), waymark_protocol::OperationError> {
        let mut changed = self.inner.routing_changed.subscribe();
        loop {
            {
                let state = self.inner.state.read().expect("routing");
                if state.stopped {
                    return Err(waymark_protocol::OperationError::new(
                        waymark_protocol::ErrorCode::Unavailable,
                        "proxy_stopped",
                    ));
                }
                for service in services {
                    if let Some(error) = state.registration_errors.get(&service.hostname) {
                        return Err(error.clone());
                    }
                }
                if state.connected
                    && services.iter().all(|service| {
                        service.routes.iter().all(|route| {
                            state
                                .forwarding
                                .get(&(service.hostname.clone(), route.path.clone()))
                                .is_some_and(|forwarding| {
                                    !forwarding.cancel.is_cancelled()
                                        && forwarding.authorization == route.authorization
                                })
                        })
                    })
                {
                    return Ok(());
                }
            }
            tokio::select! {
                _ = self.inner.closed.cancelled() => return Err(waymark_protocol::OperationError::new(waymark_protocol::ErrorCode::Unavailable, "proxy_stopped")),
                _ = changed.changed() => (),
            }
        }
    }
    async fn handle(&self, request: Request<Body>) -> Response<Body> {
        use authentication::AuthenticationError;
        use streaming::{AuthorizationError, StreamAuthorization};
        let Some(ip) = waymark_http::client_ip(&request) else {
            return forwarding::response(StatusCode::BAD_REQUEST, "Missing peer address");
        };
        let mut upload = match self.inner.limiter.request(ip) {
            Ok(u) => u,
            Err(e) => return e.response(),
        };
        let hostname = match forwarding::hostname(&request) {
            Ok(h) => h,
            Err(_) => {
                if let Err(e) = upload.classify(false) {
                    return e.response();
                }
                return forwarding::response(StatusCode::BAD_REQUEST, "Invalid request hostname");
            }
        };
        let path = match waymark_protocol::validation::canonical_path(request.uri().path()) {
            Ok(p) => p,
            Err(_) => {
                if let Err(e) = upload.classify(false) {
                    return e.response();
                }
                return forwarding::response(StatusCode::BAD_REQUEST, "Invalid request path");
            }
        };
        let (forwarding, metadata) = {
            let state = self.inner.state.read().expect("routing");
            let forwarding = state
                .forwarding
                .iter()
                .filter(|((h, p), f)| {
                    h == &hostname
                        && waymark_protocol::validation::path_matches(p, &path)
                        && !f.cancel.is_cancelled()
                })
                .max_by_key(|((_, p), _)| p.len())
                .map(|((_, p), f)| (p.clone(), f.clone()));
            let metadata = state
                .forwarding
                .iter()
                .find(|((h, p), f)| {
                    h == &hostname
                        && f.authorization.uses_bearer()
                        && authorization::metadata_path(p) == path
                        && !f.cancel.is_cancelled()
                })
                .map(|((_, p), _)| p.clone());
            (forwarding, metadata)
        };
        if let Some(resource) = metadata {
            if let Err(e) = upload.classify(false) {
                return e.response();
            }
            // RFC 9728 discovery is public and exists only for a configured MCP address.
            if !matches!(*request.method(), http::Method::GET | http::Method::HEAD) {
                return Response::builder()
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .header(http::header::ALLOW, "GET, HEAD")
                    .body(Body::empty())
                    .expect("fixed response");
            }
            let body=serde_json::to_vec(&serde_json::json!({"resource":format!("https://{hostname}{resource}"),"authorization_servers":[format!("https://{}",self.inner.config.core_hostname)],"bearer_methods_supported":["header"],"scopes_supported":["mcp"]})).expect("metadata");
            return Response::builder()
                .header(http::header::CONTENT_TYPE, "application/json")
                .header(http::header::CONTENT_LENGTH, body.len())
                .body(if request.method() == http::Method::HEAD {
                    Body::empty()
                } else {
                    Body::from(body)
                })
                .expect("fixed response");
        }
        let Some((path, forwarding)) = forwarding else {
            if let Err(e) = upload.classify(false) {
                return e.response();
            }
            return forwarding::response(StatusCode::NOT_FOUND, "Unknown service address");
        };
        let request_uri = request.uri().clone();
        let rule = &forwarding.authorization;
        let deny = |error| {
            authorization::denied(
                rule,
                &self.inner.config.core_hostname,
                &hostname,
                &path,
                &request_uri,
                error,
            )
        };
        let mut authenticated = false;
        let authorization = if *rule == Authorization::Public {
            Ok(None)
        } else {
            match authorization::token(request.headers(), rule.uses_bearer()) {
                Err(()) => {
                    if let Err(e) = upload.classify(false) {
                        return e.response();
                    }
                    return forwarding::response(
                        StatusCode::BAD_REQUEST,
                        "Ambiguous or malformed credential",
                    );
                }
                Ok(None) if *rule == Authorization::OptionalUser => Ok(None),
                _ if !self.inner.authentication.connection().connected => {
                    Err(AuthorizationError::Unavailable)
                }
                Ok(None) => Err(AuthorizationError::Invalid),
                Ok(Some(token)) => match self
                    .inner
                    .authentication
                    .authenticate(
                        &self.client,
                        &self.inner.credential.access_token,
                        &token,
                        &self.inner.closed,
                    )
                    .await
                {
                    Ok(identity) => {
                        authenticated = true;
                        let address = format!("https://{hostname}{path}");
                        if rule.allows(Some(&identity.authentication), &address) {
                            Ok(Some((address, token, identity)))
                        } else {
                            Err(AuthorizationError::Denied)
                        }
                    }
                    Err(AuthenticationError::Invalid) if *rule == Authorization::OptionalUser => {
                        Ok(None)
                    }
                    Err(AuthenticationError::Invalid) => Err(AuthorizationError::Invalid),
                    Err(AuthenticationError::Unavailable) => Err(AuthorizationError::Unavailable),
                },
            }
        };
        if let Err(e) = upload.classify(authenticated) {
            return e.response();
        }
        let authorization = match authorization {
            Ok(Some((address, token, identity))) => Some(StreamAuthorization::start(
                self.client.clone(),
                &self.inner,
                rule.clone(),
                address,
                token,
                identity,
                upload.clone(),
            )),
            Ok(None) => None,
            Err(e) => return deny(e),
        };
        let mut response = forwarding::forward(
            forwarding.clone(),
            request,
            &self.inner.tasks,
            upload,
            authorization,
        )
        .await;
        if *rule != Authorization::Public {
            response.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            response.headers_mut().remove("cdn-cache-control");
            response
                .headers_mut()
                .remove("cloudflare-cdn-cache-control");
        }
        if let Some(error) = response.extensions_mut().remove::<AuthorizationError>() {
            return authorization::denied(
                rule,
                &self.inner.config.core_hostname,
                &hostname,
                &path,
                &request_uri,
                error,
            );
        }
        response
    }
    pub fn router(&self) -> axum::Router {
        let service = self.clone();
        axum::Router::new().fallback(move |request: Request<Body>| {
            let service = service.clone();
            async move { service.handle(request).await }
        })
    }
}
fn project(
    inner: &Inner,
    routes: &BTreeMap<String, waymark_protocol::Route>,
    configurations: &BTreeMap<String, Vec<ServiceRoute>>,
) -> Result<(), waymark_protocol::OperationError> {
    let mut state = inner.state.write().expect("routing");
    let services = state
        .instances
        .as_ref()
        .map(source::services)
        .transpose()?
        .unwrap_or_default();
    let mut next = BTreeMap::new();
    for route in routes.values() {
        if let Some(local) = services.get(&route.hostname) {
            for config in local.iter().filter(|s| route.paths.contains(&s.route.path)) {
                let key = (route.hostname.clone(), config.route.path.clone());
                let Some(accepted) = configurations
                    .get(&route.hostname)
                    .and_then(|rs| rs.iter().find(|r| r.path == config.route.path))
                else {
                    continue;
                };
                if let Some(old) = state.forwarding.get(&key).filter(|f| {
                    f.registration.id == route.id
                        && f.registration.paths == route.paths
                        && f.authorization == accepted.authorization
                        && !f.cancel.is_cancelled()
                }) {
                    old.update_backends(config.backends.clone());
                    next.insert(key, old.clone());
                } else {
                    next.insert(
                        key,
                        Arc::new(forwarding::Forwarding::new(
                            route.clone(),
                            accepted.authorization.clone(),
                            config.backends.clone(),
                            None,
                        )),
                    );
                }
            }
        }
    }
    for (key, old) in &state.forwarding {
        if !next.get(key).is_some_and(|f| Arc::ptr_eq(f, old)) {
            old.cancel.cancel();
        }
    }
    state.forwarding = next;
    inner.routing_changed.send_modify(|v| *v += 1);
    Ok(())
}
#[cfg(test)]
#[path = "tests/forwarding.rs"]
mod forwarding_tests;

#[cfg(test)]
#[path = "tests/authorization.rs"]
mod authorization_tests;
