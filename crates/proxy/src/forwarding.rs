use std::{
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use axum::body::Body;
use futures_util::future::BoxFuture;
use http::{HeaderMap, Request, Response, StatusCode, header};
use hyper::{
    body::{Body as HttpBody, Frame, Incoming, SizeHint},
    upgrade::OnUpgrade,
};
use hyper_util::{
    client::legacy::Client as HttpClient,
    rt::{TokioExecutor, TokioIo},
};
use tokio_util::sync::CancellationToken;
use waymark_protocol::{ErrorCode, OperationError, User, validation};

use crate::{
    Authorization, BackendRef,
    backend::HttpConnector,
    cookies::{cookie_pairs, is_waymark_cookie, split_cookie},
    streaming::{AuthorizationError, AuthorizedIo, StreamAuthorization, StreamGate},
};

/// Local HTTP clients and cancellation shared by one route path of a label.
/// Replacing or removing the route cancels exchanges using these resources.
pub(crate) struct Forwarding {
    /// Public hostname, the upstream `Host` when a request carries none.
    pub hostname: String,
    pub authorization: Authorization,
    backends: RwLock<Vec<Arc<Backend>>>,
    pub next: AtomicUsize,
    pub cancel: CancellationToken,
}

impl Forwarding {
    pub fn new(
        hostname: String,
        authorization: Authorization,
        backends: Vec<(String, BackendRef)>,
        cancellation: Option<CancellationToken>,
    ) -> Self {
        let forwarding = Self {
            hostname,
            authorization,
            backends: RwLock::new(Vec::new()),
            next: AtomicUsize::new(0),
            cancel: cancellation.unwrap_or_default(),
        };
        forwarding.update_backends(backends);
        forwarding
    }

    /// Preserve connection clients and cancellation for surviving executions.
    /// Only removed executions or changed connector factories terminate their exchanges.
    pub fn update_backends(&self, next: Vec<(String, BackendRef)>) {
        let mut previous = self.backends.write().expect("backend pool");
        let mut replacement = Vec::with_capacity(next.len());
        for (id, connector) in next {
            if let Some(backend) = previous.iter().find(|backend| {
                backend.instance_id == id && backend.connector.same_connector(&connector)
            }) {
                replacement.push(backend.clone());
            } else {
                let client = HttpClient::builder(TokioExecutor::new())
                    .retry_canceled_requests(false)
                    .build(HttpConnector(connector.clone()));
                replacement.push(Arc::new(Backend {
                    instance_id: id,
                    connector,
                    client,
                    cancel: self.cancel.child_token(),
                }));
            }
        }
        for backend in previous.iter() {
            if !replacement.iter().any(|next| Arc::ptr_eq(next, backend)) {
                backend.cancel.cancel();
            }
        }
        *previous = replacement;
    }

    fn select_backend(&self) -> Option<Arc<Backend>> {
        let backends = self.backends.read().expect("backend pool");
        if backends.is_empty() {
            return None;
        }
        Some(backends[self.next.fetch_add(1, Ordering::Relaxed) % backends.len()].clone())
    }
}

/// One execution's retained HTTP client and cancellation lifetime within a registration.
struct Backend {
    instance_id: String,
    connector: BackendRef,
    client: HttpClient<HttpConnector, Body>,
    cancel: CancellationToken,
}

pub(crate) fn response(status: StatusCode, message: &'static str) -> Response<Body> {
    let mut response = Response::new(Body::from(message));
    *response.status_mut() = status;
    response
}

pub(crate) fn hostname(request: &Request<Body>) -> Result<String, OperationError> {
    fn canonical(value: &str) -> Option<String> {
        if value.contains('@') {
            return None;
        }
        let authority = value.parse::<http::uri::Authority>().ok()?;
        let host = authority.host().to_ascii_lowercase();
        validation::hostname(&host).ok()?;
        Some(host)
    }
    let hosts: Vec<_> = request.headers().get_all(header::HOST).iter().collect();
    if hosts.len() > 1 {
        return Err(OperationError::new(
            ErrorCode::InvalidArgument,
            "host_ambiguous",
        ));
    }
    let header = hosts
        .first()
        .and_then(|h| h.to_str().ok())
        .and_then(canonical);
    if !hosts.is_empty() && header.is_none() {
        return Err(OperationError::new(
            ErrorCode::InvalidArgument,
            "host_invalid",
        ));
    }
    let authority = request
        .uri()
        .authority()
        .and_then(|a| canonical(a.as_str()));
    match (header, authority) {
        (Some(h), Some(a)) if h == a => Ok(h),
        (Some(h), None) | (None, Some(h)) => Ok(h),
        _ => Err(OperationError::new(
            ErrorCode::InvalidArgument,
            "host_invalid",
        )),
    }
}

fn hop_headers(headers: &mut HeaderMap, upgrade: bool) {
    let names: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_owned())
        .collect();
    for name in names {
        if !upgrade || !name.eq_ignore_ascii_case("upgrade") {
            headers.remove(name);
        }
    }
    for name in [
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        headers.remove(name);
    }
    if !upgrade {
        headers.remove(header::CONNECTION);
        headers.remove(header::UPGRADE);
    }
}

/// Signed-in user name, set by the proxy only.
const REMOTE_USER: &str = "remote-user";
/// `true` or `false` beside `Remote-User`.
const WAYMARK_ADMIN: &str = "x-waymark-admin";

/// Whether a backend may read `name` as an identity header. CGI-style backends map both
/// `-` and `_` to `_`, so `Remote_User` reaches them as `REMOTE_USER`.
fn is_identity_header(name: &http::HeaderName) -> bool {
    let name = name.as_str().replace('_', "-");
    name.starts_with("x-waymark-") || name == REMOTE_USER
}

/// Remove identity headers and Waymark credentials the client sent.
/// Every other cookie reaches the application byte for byte.
fn strip_waymark_credentials(headers: &mut HeaderMap) {
    let names: Vec<_> = headers
        .keys()
        .filter(|name| is_identity_header(name))
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
    let kept: Vec<&[u8]> = cookie_pairs(headers)
        .filter(|pair| !is_waymark_cookie(split_cookie(pair).0))
        .collect();
    // Each pair came from a valid header value, so the joined value is valid too.
    let kept = http::HeaderValue::from_bytes(&kept.join(&b"; "[..]));
    headers.remove(header::COOKIE);
    if let Ok(value) = kept
        && !value.is_empty()
    {
        headers.insert(header::COOKIE, value);
    }
}

/// Tell the application who signed in. A name that is not a valid header value is not
/// forwarded, so the application sees an anonymous request.
fn set_forwarded_user(headers: &mut HeaderMap, user: Option<&User>) {
    let Some(user) = user else {
        return;
    };
    let Ok(name) = http::HeaderValue::from_str(&user.name) else {
        return;
    };
    headers.insert(REMOTE_USER, name);
    headers.insert(
        WAYMARK_ADMIN,
        http::HeaderValue::from_static(if user.admin { "true" } else { "false" }),
    );
}

/// Forward one exchange to a backend of this registration.
/// Private exchanges wait for authorization before and after the upstream call.
pub(crate) async fn forward(
    forwarding: Arc<Forwarding>,
    mut request: Request<Body>,
    tasks: &tokio_util::task::TaskTracker,
    permit: waymark_http::RequestPermit,
    authorization: Option<StreamAuthorization>,
    user: Option<&User>,
) -> Response<Body> {
    let Some(backend) = forwarding.select_backend() else {
        return response(
            StatusCode::SERVICE_UNAVAILABLE,
            "No running application backend",
        );
    };
    let gate = authorization.as_ref().map(|a| a.gate.clone());
    if let Err(response) = wait_for_authorization(gate.as_ref()).await {
        return *response;
    }
    let upgrade = is_websocket_upgrade(request.headers());
    let downstream = upgrade.then(|| hyper::upgrade::on(&mut request));
    rewrite_for_backend(&mut request, &forwarding, upgrade, user);
    let request = request.map(|body| {
        Body::new(GuardedBody::new(
            permit.request_body(body),
            backend.cancel.clone(),
            gate.clone(),
            None,
        ))
    });
    let mut upstream = match send_to_backend(&backend, request, gate.as_ref()).await {
        Ok(upstream) => upstream,
        Err(response) => return *response,
    };
    if let Err(response) = wait_for_authorization(gate.as_ref()).await {
        return *response;
    }
    if upstream.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(downstream) = downstream else {
            return response(StatusCode::BAD_GATEWAY, "Unexpected application upgrade");
        };
        let transfer = WebSocketTransfer {
            downstream,
            cancel: backend.cancel.clone(),
            permit,
            authorization,
        };
        return transfer.spawn(tasks, upstream);
    }
    hop_headers(upstream.headers_mut(), false);
    upstream.map(|body| {
        Body::new(GuardedBody::new(
            waymark_http::ScheduledBody::egress(body, permit.clone()),
            backend.cancel.clone(),
            gate,
            authorization,
        ))
    })
}

async fn wait_for_authorization(gate: Option<&Arc<StreamGate>>) -> Result<(), Box<Response<Body>>> {
    let Some(gate) = gate else {
        return Ok(());
    };
    gate.wait()
        .await
        .map_err(|error| Box::new(authorization_error(error)))
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let websocket = headers
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let connection_upgrade = headers
        .get(header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        });
    websocket && connection_upgrade
}

/// Keep the public Host, drop proxy credentials and hop-by-hop headers,
/// and send an origin-form HTTP/1.1 request to the selected backend.
/// Hop-by-hop headers go first: the client's `Connection` may name an identity header.
fn rewrite_for_backend(
    request: &mut Request<Body>,
    forwarding: &Forwarding,
    upgrade: bool,
    user: Option<&User>,
) {
    let upstream_host = request
        .headers()
        .get(header::HOST)
        .cloned()
        .or_else(|| {
            request
                .uri()
                .authority()
                .and_then(|a| a.as_str().parse().ok())
        })
        .unwrap_or_else(|| forwarding.hostname.parse().expect("accepted hostname"));
    if forwarding.authorization.uses_bearer() {
        request.headers_mut().remove(header::AUTHORIZATION);
    }
    hop_headers(request.headers_mut(), upgrade);
    strip_waymark_credentials(request.headers_mut());
    set_forwarded_user(request.headers_mut(), user);
    request.headers_mut().insert(header::HOST, upstream_host);
    let target = format!(
        "http://backend.invalid{}",
        request
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
    );
    *request.uri_mut() = target.parse().expect("existing path and query");
    *request.version_mut() = http::Version::HTTP_11;
}

async fn send_to_backend(
    backend: &Backend,
    request: Request<Body>,
    gate: Option<&Arc<StreamGate>>,
) -> Result<Response<Incoming>, Box<Response<Body>>> {
    let result = tokio::select! {
        biased;
        _ = backend.cancel.cancelled() => {
            return Err(Box::new(response(StatusCode::SERVICE_UNAVAILABLE, "Forwarding closed")));
        }
        error = async { gate.expect("guarded authorization").ended().await }, if gate.is_some() => {
            return Err(Box::new(authorization_error(error)));
        }
        result = backend.client.request(request) => result,
    };
    result.map_err(|error| {
        let response = backend_failure(gate);
        if response.status() == StatusCode::BAD_GATEWAY {
            tracing::warn!(
                instance = backend.instance_id,
                error = %error_chain(&error),
                "Application connection failed"
            );
        }
        Box::new(response)
    })
}

/// An error with its causes, which name the refused address or timeout.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

/// Report authorization failure before the backend connection error.
fn backend_failure(gate: Option<&Arc<StreamGate>>) -> Response<Body> {
    if let Some(error) = gate.and_then(|g| g.failure()) {
        return authorization_error(error);
    }
    response(StatusCode::BAD_GATEWAY, "Application connection failed")
}

/// Downstream half and lifetime of one WebSocket exchange after the backend accepted the upgrade.
struct WebSocketTransfer {
    downstream: OnUpgrade,
    cancel: CancellationToken,
    permit: waymark_http::RequestPermit,
    authorization: Option<StreamAuthorization>,
}

impl WebSocketTransfer {
    /// Copy both directions in a tracked task and return the 101 response to the client.
    fn spawn(
        self,
        tasks: &tokio_util::task::TaskTracker,
        mut upstream: Response<Incoming>,
    ) -> Response<Body> {
        let upgraded = hyper::upgrade::on(&mut upstream);
        tasks.spawn(async move {
            let cancel = self.cancel.clone();
            tokio::select! {
                biased;
                _ = cancel.cancelled() => (),
                _ = self.copy(upgraded) => (),
            }
        });
        hop_headers(upstream.headers_mut(), true);
        upstream.map(|_| Body::empty())
    }

    async fn copy(self, upgraded: OnUpgrade) -> std::io::Result<()> {
        let Self {
            downstream,
            permit,
            authorization,
            ..
        } = self;
        let gate = authorization.as_ref().map(|a| a.gate.clone());
        let (downstream, upstream) =
            tokio::try_join!(downstream, upgraded).map_err(std::io::Error::other)?;
        let downstream = waymark_http::ScheduledIo::new(TokioIo::new(downstream), permit);
        let mut downstream = AuthorizedIo::new(downstream, gate.clone());
        let mut upstream = AuthorizedIo::new(TokioIo::new(upstream), gate);
        tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await?;
        Ok(())
    }
}

/// Ends an HTTP request or response body when its forwarding is cancelled.
/// Cancellation wakes the body even when the peer sends no further data.
struct GuardedBody<B> {
    inner: Pin<Box<B>>,
    cancelled: BoxFuture<'static, ()>,
    gate: Option<Arc<StreamGate>>,
    waiting: Option<BoxFuture<'static, Result<(), AuthorizationError>>>,
    _authorization: Option<StreamAuthorization>,
}

impl<B> GuardedBody<B> {
    fn new(
        inner: B,
        cancel: CancellationToken,
        gate: Option<Arc<StreamGate>>,
        authorization: Option<StreamAuthorization>,
    ) -> Self {
        Self {
            inner: Box::pin(inner),
            cancelled: Box::pin(cancel.cancelled_owned()),
            gate,
            waiting: None,
            _authorization: authorization,
        }
    }
}

impl<B: HttpBody> HttpBody for GuardedBody<B>
where
    B::Error: Into<axum::BoxError>,
{
    type Data = B::Data;
    type Error = axum::BoxError;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        let frame = if let Some(gate) = &this.gate {
            match std::task::ready!(gate.poll_when_open(cx, &mut this.waiting, |cx| {
                this.inner.as_mut().poll_frame(cx)
            })) {
                Ok(frame) => frame,
                Err(error) => return Poll::Ready(Some(Err(Box::new(error)))),
            }
        } else {
            std::task::ready!(this.inner.as_mut().poll_frame(cx))
        };
        Poll::Ready(frame.map(|r| r.map_err(Into::into)))
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

fn authorization_error(error: AuthorizationError) -> Response<Body> {
    let mut response = response(
        match error {
            AuthorizationError::Invalid => StatusCode::UNAUTHORIZED,
            AuthorizationError::Denied => StatusCode::FORBIDDEN,
            AuthorizationError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        },
        "Service authorization changed",
    );
    response.extensions_mut().insert(error);
    response
}
