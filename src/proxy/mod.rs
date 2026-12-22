//! Shared proxy routing and the proxy's Interconnect runner.
mod authentication;
mod authorization;
mod backend;
mod cookies;
mod forwarding;
mod local_backends;
mod response_headers;
mod runner;
mod streaming;
pub use authorization::Authorization;
use authorization::{AuthorizationError, Credential, Decision};
use axum::body::Body;
pub use backend::{BackendConnector, BackendIo, BackendRef};
use forwarding::Forwarding;
use http::{Request, Response, StatusCode};
pub use local_backends::{ApplicationInstance, ApplicationSource, Service};
pub use runner::ProxyRunner;
use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
    task::Poll,
};
use streaming::{Reauthentication, StreamAuthorization};
use tokio::sync::watch;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
/// Management hostname for browser login and MCP authorization-server discovery.
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub management_hostname: String,
}
impl ProxyConfig {
    /// The zone under Core's reserved label.
    fn zone(&self) -> &str {
        self.management_hostname
            .split_once('.')
            .map_or("", |(_, zone)| zone)
    }
    /// The public hostname of a label.
    pub fn hostname(&self, label: &str) -> String {
        format!("{label}.{}", self.zone())
    }
    /// The label of a public hostname under the zone.
    fn label<'a>(&self, hostname: &'a str) -> Option<&'a str> {
        hostname
            .strip_suffix(self.zone())
            .and_then(|label| label.strip_suffix('.'))
            .filter(|label| validation::label(label).is_ok())
    }
}
use crate::protocol::{ErrorCode, OperationError, validation};
use crate::rate_limit::RateLimiter;
/// A public path prefix of a label and the authorization of its requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRoute {
    path: String,
    authorization: Authorization,
}
impl ServiceRoute {
    /// `path` defaults to `/mcp` for MCP services, otherwise `/`, and must be canonical.
    pub fn new(path: Option<&str>, authorization: Authorization) -> Result<Self, OperationError> {
        let path = path.unwrap_or(if authorization.uses_bearer() {
            "/mcp"
        } else {
            "/"
        });
        if validation::canonical_path(path)? != path {
            return Err(OperationError::new(
                ErrorCode::InvalidArgument,
                "path_invalid",
            ));
        }
        Ok(Self {
            path: path.into(),
            authorization,
        })
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn authorization(&self) -> &Authorization {
        &self.authorization
    }
}
/// Forwarding keyed by (label, route path), plus the local application instances and
/// Interconnect session that the Interconnect client and request handler share.
#[derive(Default)]
struct RoutingTable {
    forwarding: BTreeMap<(String, String), Arc<Forwarding>>,
    refused_routes: BTreeMap<String, OperationError>,
    local_refusals: BTreeMap<String, OperationError>,
    services: Option<local_backends::ServiceBackendsByLabel>,
    session_cancel: Option<CancellationToken>,
    stopped: bool,
}
struct Inner {
    /// Changed through [`Inner::update_routing`] and [`Inner::update_instances`].
    routing: RwLock<RoutingTable>,
    tasks: TaskTracker,
    /// Bumped when the local application instances change; the Interconnect client then
    /// reconciles them. Kept apart from `routing_changed`, which the reconciliation bumps.
    instances_changed: watch::Sender<u64>,
    /// Bumped on every routing change; services wait on it.
    routing_changed: watch::Sender<u64>,
    closed: CancellationToken,
    limiter: RateLimiter,
    config: ProxyConfig,
    authentication: Arc<authentication::AuthenticationCache>,
}
impl Inner {
    /// Changes the routing table and, while still holding it, wakes the tasks waiting on it.
    fn update_routing<R>(&self, update: impl FnOnce(&mut RoutingTable) -> R) -> R {
        let mut routing = self.routing.write().expect("routing");
        let result = update(&mut routing);
        self.routing_changed.send_modify(|v| *v += 1);
        result
    }
    /// [`Inner::update_routing`] for a change of the local application instances.
    fn update_instances<R>(&self, update: impl FnOnce(&mut RoutingTable) -> R) -> R {
        self.update_routing(|routing| {
            let result = update(routing);
            self.instances_changed.send_modify(|v| *v += 1);
            result
        })
    }
    fn stop(&self) {
        self.update_instances(|routing| {
            routing.stopped = true;
            routing.cancel_session_and_forwarding();
            self.authentication.disconnected();
            self.closed.cancel();
        });
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        self.stop();
    }
}

impl RoutingTable {
    /// Ends the Interconnect session and every exchange forwarded by this table.
    fn cancel_session_and_forwarding(&mut self) {
        if let Some(cancel) = &self.session_cancel {
            cancel.cancel();
        }
        for forwarding in self.forwarding.values() {
            forwarding.cancel.cancel();
        }
        self.forwarding.clear();
    }

    /// `Ready` once every service route forwards with its requested authorization,
    /// or once Core rejected one of the hostnames.
    fn poll_services(
        &self,
        services: &[Service],
        connected: bool,
    ) -> Poll<Result<(), OperationError>> {
        if self.stopped {
            return Poll::Ready(Err(proxy_stopped()));
        }
        let rejected = services.iter().find_map(|service| {
            self.local_refusals
                .get(&service.label)
                .or_else(|| self.refused_routes.get(&service.label))
        });
        if let Some(error) = rejected {
            return Poll::Ready(Err(error.clone()));
        }
        if connected && services.iter().all(|service| self.forwards(service)) {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }

    fn forwards(&self, service: &Service) -> bool {
        self.forwarding
            .get(&(service.label.clone(), service.route.path.clone()))
            .is_some_and(|forwarding| {
                !forwarding.cancel.is_cancelled()
                    && forwarding.authorization == service.route.authorization
            })
    }

    /// Active route with the longest path containing `path`.
    fn longest_match(&self, label: &str, path: &str) -> Option<MatchedRoute> {
        self.forwarding
            .iter()
            .filter(|((l, p), f)| {
                l == label && validation::path_matches(p, path) && !f.cancel.is_cancelled()
            })
            .max_by_key(|((_, p), _)| p.len())
            .map(|((l, p), f)| MatchedRoute {
                label: l.clone(),
                path: p.clone(),
                forwarding: f.clone(),
            })
    }

    /// MCP route path whose RFC 9728 metadata URL is `path`.
    fn metadata_resource(&self, label: &str, path: &str) -> Option<String> {
        self.forwarding
            .iter()
            .find(|((l, p), f)| {
                l == label
                    && f.authorization.uses_bearer()
                    && authorization::metadata_path(p) == path
                    && !f.cancel.is_cancelled()
            })
            .map(|((_, p), _)| p.clone())
    }
}

/// Route that serves a request: a label and the route path under it.
struct MatchedRoute {
    label: String,
    path: String,
    forwarding: Arc<Forwarding>,
}
impl MatchedRoute {
    fn rule(&self) -> &Authorization {
        &self.forwarding.authorization
    }
}

/// A request the route's rule admits.
struct Authorized {
    permit: crate::rate_limit::RequestPermit,
    /// Reauthenticates a private exchange while it streams.
    stream: Option<StreamAuthorization>,
    /// Signed-in user forwarded to the application.
    user: Option<crate::protocol::User>,
}

#[derive(Clone)]
pub struct Proxy {
    inner: Arc<Inner>,
}
impl Proxy {
    /// Wait until Core has accepted these services and the local proxy can forward them.
    pub async fn wait_for_services(&self, services: &[Service]) -> Result<(), OperationError> {
        let mut changed = self.inner.routing_changed.subscribe();
        loop {
            let connected = self.inner.authentication.connection().connected;
            let readiness = self
                .inner
                .routing
                .read()
                .expect("routing")
                .poll_services(services, connected);
            if let Poll::Ready(result) = readiness {
                return result;
            }
            tokio::select! {
                _ = self.inner.closed.cancelled() => return Err(proxy_stopped()),
                _ = changed.changed() => (),
            }
        }
    }

    /// Request pipeline: validate the address, look up the route, serve protected-resource
    /// metadata, authorize, then forward.
    async fn handle(&self, request: Request<Body>) -> Response<Body> {
        let Some(ip) = crate::rate_limit::client_ip(&request) else {
            return forwarding::response(StatusCode::BAD_REQUEST, "Missing peer address");
        };
        let permit = match self.inner.limiter.request(ip) {
            Ok(permit) => permit,
            Err(error) => return error.response(),
        };
        let route = match self.route_request(&request) {
            Ok(route) => route,
            // Answered without a credential: count it as unauthenticated.
            Err(response) => {
                return match permit.classify(crate::rate_limit::Traffic::Unauthenticated) {
                    Ok(_) => *response,
                    Err(error) => error.response(),
                };
            }
        };
        let page_load = response_headers::is_page_load(request.headers());
        let Authorized {
            permit,
            stream,
            user,
        } = match self
            .authorize(request.headers(), request.uri(), page_load, &route, permit)
            .await
        {
            Ok(authorized) => authorized,
            Err(response) => return *response,
        };
        let request_uri = request.uri().clone();
        let mut response = match forwarding::forward(
            route.forwarding.clone(),
            request,
            &self.inner.tasks,
            permit,
            stream,
            user.as_ref(),
        )
        .await
        {
            Ok(response) => response,
            Err(error) => return self.denied(&route, &request_uri, page_load, error),
        };
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            if *route.rule() != Authorization::Public {
                response_headers::set_private_cache_control(response.headers_mut(), page_load);
            }
            response_headers::prevent_stream_transformation(response.headers_mut());
        }
        response_headers::strip_waymark_set_cookies(response.headers_mut());
        response
    }

    /// The route that forwards the request. `Err` answers the request here: an invalid or
    /// unknown service address, or protected-resource metadata.
    fn route_request(&self, request: &Request<Body>) -> Result<MatchedRoute, Box<Response<Body>>> {
        let (hostname, path) = request_address(request)
            .map_err(|message| Box::new(forwarding::response(StatusCode::BAD_REQUEST, message)))?;
        let unknown = || {
            Box::new(forwarding::response(
                StatusCode::NOT_FOUND,
                "Unknown service address",
            ))
        };
        let label = self.inner.config.label(&hostname).ok_or_else(unknown)?;
        let (route, metadata_resource) = {
            let routing = self.inner.routing.read().expect("routing");
            (
                routing.longest_match(label, &path),
                routing.metadata_resource(label, &path),
            )
        };
        if let Some(resource) = metadata_resource {
            return Err(Box::new(
                self.protected_resource_metadata(request, &hostname, &resource),
            ));
        }
        route.ok_or_else(unknown)
    }

    /// RFC 9728 discovery is public and exists only for a configured MCP address.
    fn protected_resource_metadata(
        &self,
        request: &Request<Body>,
        hostname: &str,
        resource: &str,
    ) -> Response<Body> {
        if !matches!(*request.method(), http::Method::GET | http::Method::HEAD) {
            return Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(http::header::ALLOW, "GET, HEAD")
                .body(Body::empty())
                .expect("fixed response");
        }
        let metadata = serde_json::json!({
            "resource": format!("https://{hostname}{resource}"),
            "authorization_servers": [format!("https://{}", self.inner.config.management_hostname)],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp"],
        });
        let body = serde_json::to_vec(&metadata).expect("metadata");
        Response::builder()
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONTENT_LENGTH, body.len())
            .body(if request.method() == http::Method::HEAD {
                Body::empty()
            } else {
                Body::from(body)
            })
            .expect("fixed response")
    }

    /// Authenticate the request credential, count the request against the matching rate
    /// limit, apply the route's rule, and start stream authorization for an authenticated
    /// exchange.
    async fn authorize(
        &self,
        headers: &http::HeaderMap,
        request_uri: &http::Uri,
        page_load: bool,
        route: &MatchedRoute,
        permit: crate::rate_limit::UnclassifiedPermit,
    ) -> Result<Authorized, Box<Response<Body>>> {
        let token = route.rule().credential(headers);
        let result = match &token {
            Ok(Some(token)) => Some(
                self.inner
                    .authentication
                    .authenticate(token, &self.inner.closed)
                    .await,
            ),
            _ => None,
        };
        let credential = match (&token, &result) {
            (Err(()), _) => Credential::Malformed,
            (_, None) => Credential::Absent,
            (_, Some(result)) => Credential::from(result),
        };
        let traffic = match credential {
            _ if *route.rule() == Authorization::Public => crate::rate_limit::Traffic::PublicRoute,
            Credential::Authenticated(_) => crate::rate_limit::Traffic::Authenticated,
            _ => crate::rate_limit::Traffic::Unauthenticated,
        };
        let permit = permit
            .classify(traffic)
            .map_err(|e| Box::new(e.response()))?;
        let (allowed, user) = match route.rule().decide(credential, &route.label) {
            Decision::Anonymous => (false, None),
            Decision::Allow { user } => (true, user.cloned()),
            Decision::Deny(error) => {
                return Err(Box::new(self.denied(route, request_uri, page_load, error)));
            }
        };
        // A request allowed by its identity stays authorized only while its token does.
        let stream = match (token, result) {
            (Ok(Some(token)), Some(Ok(authentication))) if allowed => {
                let reauthentication = Reauthentication {
                    rule: route.rule().clone(),
                    label: route.label.clone(),
                    token,
                };
                Some(StreamAuthorization::start(
                    &self.inner,
                    reauthentication,
                    authentication,
                ))
            }
            _ => None,
        };
        Ok(Authorized {
            permit,
            stream,
            user,
        })
    }

    fn denied(
        &self,
        route: &MatchedRoute,
        request_uri: &http::Uri,
        page_load: bool,
        error: AuthorizationError,
    ) -> Response<Body> {
        authorization::denied(
            route.rule(),
            &self.inner.config.management_hostname,
            &self.inner.config.hostname(&route.label),
            &route.path,
            request_uri,
            page_load,
            error,
        )
    }

    pub fn router(&self) -> axum::Router {
        let service = self.clone();
        axum::Router::new().fallback(move |request: Request<Body>| {
            let service = service.clone();
            async move { service.handle(request).await }
        })
    }
}

/// Canonical hostname and path of the requested service address.
/// `Err` carries the message of the 400 response.
fn request_address(request: &Request<Body>) -> Result<(String, String), &'static str> {
    let hostname = forwarding::hostname(request).map_err(|_| "Invalid request hostname")?;
    let path =
        validation::canonical_path(request.uri().path()).map_err(|_| "Invalid request path")?;
    Ok((hostname, path))
}

fn proxy_stopped() -> OperationError {
    OperationError::new(ErrorCode::Unavailable, "proxy_stopped")
}

/// Rebuild forwarding from the labels Core accepted and the local backends.
/// Unchanged forwarding keeps its exchanges; replaced or removed forwarding is cancelled.
fn rebuild_forwarding(
    config: &ProxyConfig,
    routing: &mut RoutingTable,
    accepted: &std::collections::BTreeSet<String>,
) {
    let mut next = BTreeMap::new();
    for label in accepted {
        let Some(local) = routing
            .services
            .as_ref()
            .and_then(|services| services.get(label))
        else {
            continue;
        };
        let hostname = config.hostname(label);
        for backends in local {
            let key = (label.clone(), backends.route.path.clone());
            let forwarding = reuse_or_create_forwarding(
                routing.forwarding.get(&key),
                &hostname,
                &backends.route.authorization,
                &backends.backends,
            );
            next.insert(key, forwarding);
        }
    }
    for (key, old) in &routing.forwarding {
        if !next.get(key).is_some_and(|f| Arc::ptr_eq(f, old)) {
            old.cancel.cancel();
        }
    }
    routing.forwarding = next;
}

/// Keep forwarding whose authorization is unchanged; otherwise replace it.
fn reuse_or_create_forwarding(
    current: Option<&Arc<Forwarding>>,
    hostname: &str,
    authorization: &Authorization,
    backends: &[(String, BackendRef)],
) -> Arc<Forwarding> {
    let reusable =
        current.filter(|f| f.authorization == *authorization && !f.cancel.is_cancelled());
    if let Some(existing) = reusable {
        existing.update_backends(backends.to_vec());
        return existing.clone();
    }
    Arc::new(Forwarding::new(
        hostname.to_owned(),
        authorization.clone(),
        backends.to_vec(),
    ))
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
#[path = "tests/forwarding.rs"]
mod forwarding_tests;

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
#[path = "tests/authorization.rs"]
mod authorization_tests;
