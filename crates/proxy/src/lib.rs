//! Shared proxy routing and the Interconnect API client.
mod authentication;
mod authorization;
mod backend;
mod client;
mod forwarding;
mod local_backends;
mod streaming;
pub use authorization::Authorization;
use axum::body::Body;
pub use backend::{BackendConnector, BackendIo, BackendRef};
pub use client::InterconnectClient;
use forwarding::Forwarding;
use http::{Request, Response, StatusCode};
pub use local_backends::{ApplicationInstance, ApplicationSource, Service};
use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
    task::Poll,
};
use streaming::{AuthorizationError, Reauthentication, StreamAuthorization};
use tokio::sync::watch;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
/// Management hostname for browser login and MCP authorization-server discovery.
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub core_hostname: String,
}
pub use waymark_http::{RateLimitConfig, RateLimiter};
use waymark_protocol::{ErrorCode, InstallationAccessToken, OperationError, validation};
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServiceRoute {
    pub path: String,
    pub authorization: Authorization,
}
/// Forwarding keyed by (hostname, route path), plus the local application instances and
/// Interconnect session status that the Interconnect client and request handler share.
#[derive(Default)]
struct RoutingTable {
    forwarding: BTreeMap<(String, String), Arc<Forwarding>>,
    registration_errors: BTreeMap<String, OperationError>,
    instances: Option<BTreeMap<String, ApplicationInstance>>,
    session_cancel: Option<CancellationToken>,
    connected: bool,
    stopped: bool,
}
struct Inner {
    routing: RwLock<RoutingTable>,
    tasks: TaskTracker,
    /// Bumped when the local application instances change.
    instances_changed: watch::Sender<u64>,
    routing_changed: watch::Sender<u64>,
    closed: CancellationToken,
    installation_access_token: InstallationAccessToken,
    limiter: RateLimiter,
    config: ProxyConfig,
    authentication: Arc<authentication::AuthenticationCache>,
}
impl Inner {
    fn stop(&self) {
        let mut routing = self.routing.write().expect("routing");
        routing.stopped = true;
        routing.connected = false;
        routing.cancel_session_and_forwarding();
        self.authentication.disconnected();
        self.closed.cancel();
        self.instances_changed.send_modify(|v| *v += 1);
        self.routing_changed.send_modify(|v| *v += 1);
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
    fn poll_services(&self, services: &[Service]) -> Poll<Result<(), OperationError>> {
        if self.stopped {
            return Poll::Ready(Err(proxy_stopped()));
        }
        let rejected = services
            .iter()
            .find_map(|service| self.registration_errors.get(&service.hostname));
        if let Some(error) = rejected {
            return Poll::Ready(Err(error.clone()));
        }
        if self.connected && services.iter().all(|service| self.forwards(service)) {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }

    fn forwards(&self, service: &Service) -> bool {
        service.routes.iter().all(|route| {
            self.forwarding
                .get(&(service.hostname.clone(), route.path.clone()))
                .is_some_and(|forwarding| {
                    !forwarding.cancel.is_cancelled()
                        && forwarding.authorization == route.authorization
                })
        })
    }

    /// Active route with the longest path containing `path`.
    fn longest_match(&self, hostname: &str, path: &str) -> Option<MatchedRoute> {
        self.forwarding
            .iter()
            .filter(|((h, p), f)| {
                h == hostname && validation::path_matches(p, path) && !f.cancel.is_cancelled()
            })
            .max_by_key(|((_, p), _)| p.len())
            .map(|((h, p), f)| MatchedRoute {
                hostname: h.clone(),
                path: p.clone(),
                forwarding: f.clone(),
            })
    }

    /// MCP route path whose RFC 9728 metadata URL is `path`.
    fn metadata_resource(&self, hostname: &str, path: &str) -> Option<String> {
        self.forwarding
            .iter()
            .find(|((h, p), f)| {
                h == hostname
                    && f.authorization.uses_bearer()
                    && authorization::metadata_path(p) == path
                    && !f.cancel.is_cancelled()
            })
            .map(|((_, p), _)| p.clone())
    }
}

/// Route that serves a request, with the service address its rule protects.
struct MatchedRoute {
    hostname: String,
    path: String,
    forwarding: Arc<Forwarding>,
}
impl MatchedRoute {
    fn rule(&self) -> &Authorization {
        &self.forwarding.authorization
    }
    fn service_address(&self) -> String {
        format!("https://{}{}", self.hostname, self.path)
    }
}

/// Identity behind a request credential, before the route's rule is applied.
enum Identification {
    Anonymous,
    Authenticated {
        token: Arc<str>,
        authentication: Box<authentication::CachedAuthentication>,
    },
    Failed(AuthorizationError),
}
/// The request carries an ambiguous or malformed credential.
struct MalformedCredential;

#[derive(Clone)]
pub struct Proxy {
    inner: Arc<Inner>,
    client: waymark_interconnect::InterconnectClient,
}
impl Proxy {
    /// Wait until Core has accepted these services and the local proxy can forward them.
    pub async fn wait_for_services(&self, services: &[Service]) -> Result<(), OperationError> {
        let mut changed = self.inner.routing_changed.subscribe();
        loop {
            let readiness = self
                .inner
                .routing
                .read()
                .expect("routing")
                .poll_services(services);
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
        let Some(ip) = waymark_http::client_ip(&request) else {
            return forwarding::response(StatusCode::BAD_REQUEST, "Missing peer address");
        };
        let mut upload = match self.inner.limiter.request(ip) {
            Ok(upload) => upload,
            Err(error) => return error.response(),
        };
        let (hostname, path) = match request_address(&request) {
            Ok(address) => address,
            Err(message) => {
                let response = forwarding::response(StatusCode::BAD_REQUEST, message);
                return respond_unauthenticated(&mut upload, response);
            }
        };
        let (route, metadata_resource) = {
            let routing = self.inner.routing.read().expect("routing");
            (
                routing.longest_match(&hostname, &path),
                routing.metadata_resource(&hostname, &path),
            )
        };
        if let Some(resource) = metadata_resource {
            let response = self.protected_resource_metadata(&request, &hostname, &resource);
            return respond_unauthenticated(&mut upload, response);
        }
        let Some(route) = route else {
            let response = forwarding::response(StatusCode::NOT_FOUND, "Unknown service address");
            return respond_unauthenticated(&mut upload, response);
        };
        let authorization = match self
            .authorize(request.headers(), request.uri(), &route, &mut upload)
            .await
        {
            Ok(authorization) => authorization,
            Err(response) => return response,
        };
        let request_uri = request.uri().clone();
        let mut response = forwarding::forward(
            route.forwarding.clone(),
            request,
            &self.inner.tasks,
            upload,
            authorization,
        )
        .await;
        if *route.rule() != Authorization::Public {
            disable_caching(response.headers_mut());
        }
        if let Some(error) = response.extensions_mut().remove::<AuthorizationError>() {
            return self.denied(&route, &request_uri, error);
        }
        response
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
            "authorization_servers": [format!("https://{}", self.inner.config.core_hostname)],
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

    /// Apply the route's rule, count the request against the matching rate limit, and start
    /// stream authorization for an authenticated private exchange.
    async fn authorize(
        &self,
        headers: &http::HeaderMap,
        request_uri: &http::Uri,
        route: &MatchedRoute,
        upload: &mut waymark_http::Upload,
    ) -> Result<Option<StreamAuthorization>, Response<Body>> {
        let Ok(identification) = self.identify(headers, route.rule()).await else {
            let response =
                forwarding::response(StatusCode::BAD_REQUEST, "Ambiguous or malformed credential");
            return Err(respond_unauthenticated(upload, response));
        };
        let authenticated = matches!(identification, Identification::Authenticated { .. });
        upload.classify(authenticated).map_err(|e| e.response())?;
        let (token, authentication) = match identification {
            Identification::Anonymous => return Ok(None),
            Identification::Failed(error) => return Err(self.denied(route, request_uri, error)),
            Identification::Authenticated {
                token,
                authentication,
            } => (token, authentication),
        };
        let address = route.service_address();
        if !route
            .rule()
            .allows(Some(&authentication.authentication), &address)
        {
            return Err(self.denied(route, request_uri, AuthorizationError::Denied));
        }
        let reauthentication = Reauthentication {
            service: self.client.clone(),
            access_token: self.inner.installation_access_token.access_token.clone(),
            rule: route.rule().clone(),
            address,
            token,
        };
        Ok(Some(StreamAuthorization::start(
            &self.inner,
            reauthentication,
            *authentication,
            upload.clone(),
        )))
    }

    /// Authenticate the request credential through the Interconnect session.
    async fn identify(
        &self,
        headers: &http::HeaderMap,
        rule: &Authorization,
    ) -> Result<Identification, MalformedCredential> {
        use authentication::AuthenticationError;
        if *rule == Authorization::Public {
            return Ok(Identification::Anonymous);
        }
        let token = match authorization::token(headers, rule.uses_bearer()) {
            Err(()) => return Err(MalformedCredential),
            Ok(None) if *rule == Authorization::OptionalUser => {
                return Ok(Identification::Anonymous);
            }
            _ if !self.inner.authentication.connection().connected => {
                return Ok(Identification::Failed(AuthorizationError::Unavailable));
            }
            Ok(None) => return Ok(Identification::Failed(AuthorizationError::Invalid)),
            Ok(Some(token)) => token,
        };
        let result = self
            .inner
            .authentication
            .authenticate(
                &self.client,
                &self.inner.installation_access_token.access_token,
                &token,
                &self.inner.closed,
            )
            .await;
        Ok(match result {
            Ok(authentication) => Identification::Authenticated {
                token,
                authentication: Box::new(authentication),
            },
            Err(AuthenticationError::Invalid) if *rule == Authorization::OptionalUser => {
                Identification::Anonymous
            }
            Err(AuthenticationError::Invalid) => {
                Identification::Failed(AuthorizationError::Invalid)
            }
            Err(AuthenticationError::Unavailable) => {
                Identification::Failed(AuthorizationError::Unavailable)
            }
        })
    }

    fn denied(
        &self,
        route: &MatchedRoute,
        request_uri: &http::Uri,
        error: AuthorizationError,
    ) -> Response<Body> {
        authorization::denied(
            route.rule(),
            &self.inner.config.core_hostname,
            &route.hostname,
            &route.path,
            request_uri,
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

/// Count the request against the unauthenticated rate limit, then answer it.
fn respond_unauthenticated(
    upload: &mut waymark_http::Upload,
    response: Response<Body>,
) -> Response<Body> {
    match upload.classify(false) {
        Ok(()) => response,
        Err(error) => error.response(),
    }
}

/// Private responses must not be stored by browsers or Cloudflare.
fn disable_caching(headers: &mut http::HeaderMap) {
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    headers.remove("cdn-cache-control");
    headers.remove("cloudflare-cdn-cache-control");
}

fn proxy_stopped() -> OperationError {
    OperationError::new(ErrorCode::Unavailable, "proxy_stopped")
}

/// Rebuild forwarding from Core's accepted routes and the local backends.
/// Unchanged forwarding keeps its exchanges; replaced or removed forwarding is cancelled.
fn rebuild_forwarding(
    inner: &Inner,
    routes: &BTreeMap<String, waymark_protocol::Route>,
    configurations: &BTreeMap<String, Vec<ServiceRoute>>,
) -> Result<(), OperationError> {
    let mut routing = inner.routing.write().expect("routing");
    let services = routing
        .instances
        .as_ref()
        .map(local_backends::service_backends)
        .transpose()?
        .unwrap_or_default();
    let mut next = BTreeMap::new();
    for route in routes.values() {
        let Some(local) = services.get(&route.hostname) else {
            continue;
        };
        for backends in local.iter().filter(|s| route.paths.contains(&s.route.path)) {
            let Some(accepted) = configurations
                .get(&route.hostname)
                .and_then(|rs| rs.iter().find(|r| r.path == backends.route.path))
            else {
                continue;
            };
            let key = (route.hostname.clone(), backends.route.path.clone());
            let forwarding = reuse_or_create_forwarding(
                routing.forwarding.get(&key),
                route,
                &accepted.authorization,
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
    inner.routing_changed.send_modify(|v| *v += 1);
    Ok(())
}

/// Keep forwarding whose registration and authorization are unchanged; otherwise replace it.
fn reuse_or_create_forwarding(
    current: Option<&Arc<Forwarding>>,
    route: &waymark_protocol::Route,
    authorization: &Authorization,
    backends: &[(String, BackendRef)],
) -> Arc<Forwarding> {
    let reusable = current.filter(|f| {
        f.registration.id == route.id
            && f.registration.paths == route.paths
            && f.authorization == *authorization
            && !f.cancel.is_cancelled()
    });
    if let Some(existing) = reusable {
        existing.update_backends(backends.to_vec());
        return existing.clone();
    }
    Arc::new(Forwarding::new(
        route.clone(),
        authorization.clone(),
        backends.to_vec(),
        None,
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
