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
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use hyper_util::{
    client::legacy::Client as HttpClient,
    rt::{TokioExecutor, TokioIo},
};
use tokio_util::sync::CancellationToken;
use waymark_protocol::{ErrorCode, OperationError, interconnect::*, validation};

use crate::{
    Authorization, BackendRef,
    backend::HttpConnector,
    streaming::{AuthorizationError, AuthorizedIo, StreamAuthorization, StreamGate},
};

/// Local HTTP clients and cancellation shared by all routes of one domain registration.
/// Replacing or removing the registration cancels exchanges using these resources.
pub(crate) struct Forwarding {
    pub registration: Route,
    pub authorization: Authorization,
    backends: RwLock<Vec<Arc<Backend>>>,
    pub next: AtomicUsize,
    pub cancel: CancellationToken,
}

impl Forwarding {
    pub fn new(
        registration: Route,
        authorization: Authorization,
        backends: Vec<(String, BackendRef)>,
        cancellation: Option<CancellationToken>,
    ) -> Self {
        let forwarding = Self {
            registration,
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

fn strip_waymark_credentials(headers: &mut HeaderMap) {
    let names: Vec<_> = headers
        .keys()
        .filter(|n| n.as_str().starts_with("x-waymark-"))
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
    let cookies: Vec<_> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter(|v| {
            v.split_once('=').is_some_and(|(name, _)| {
                name != "waymark_session" && name != "waymark_login_challenge"
            })
        })
        .map(str::to_owned)
        .collect();
    headers.remove(header::COOKIE);
    if !cookies.is_empty()
        && let Ok(value) = cookies.join("; ").parse()
    {
        headers.insert(header::COOKIE, value);
    }
}

pub(crate) async fn forward(
    forwarding: Arc<Forwarding>,
    mut request: Request<Body>,
    tasks: &tokio_util::task::TaskTracker,
    upload: waymark_http::Upload,
    authorization: Option<StreamAuthorization>,
) -> Response<Body> {
    let Some(backend) = forwarding.select_backend() else {
        return response(
            StatusCode::SERVICE_UNAVAILABLE,
            "No running application backend",
        );
    };
    let gate = authorization.as_ref().map(|a| a.gate.clone());
    if let Some(gate) = &gate
        && let Err(error) = gate.wait().await
    {
        return authorization_error(error);
    }
    let upgrade = request
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && request
            .headers()
            .get(header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
            });
    let downstream = if upgrade {
        Some(hyper::upgrade::on(&mut request))
    } else {
        None
    };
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
        .unwrap_or_else(|| {
            forwarding
                .registration
                .hostname
                .parse()
                .expect("accepted hostname")
        });
    if forwarding.authorization.uses_bearer() {
        request.headers_mut().remove(header::AUTHORIZATION);
    }
    strip_waymark_credentials(request.headers_mut());
    hop_headers(request.headers_mut(), upgrade);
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
    let request = request.map(|body| {
        Body::new(GuardedBody::new(
            upload.body(body),
            backend.cancel.clone(),
            gate.clone(),
            None,
        ))
    });
    let mut upstream = tokio::select! {biased;
        _=backend.cancel.cancelled()=>return response(StatusCode::SERVICE_UNAVAILABLE,"Forwarding closed"),
        error=async {gate.as_ref().expect("guarded authorization").ended().await}, if gate.is_some()=>return authorization_error(error),
        result=backend.client.request(request)=>match result {
            Ok(response)=>response,
            Err(_)=>{
                if let Some(error)=upload.rejection() {return error.response();}
                if let Some(error)=gate.as_ref().and_then(|g|g.failure()) {return authorization_error(error);}
                return response(StatusCode::BAD_GATEWAY,"Application connection failed");
            }
        },
    };
    if let Some(gate) = &gate
        && let Err(error) = gate.wait().await
    {
        return authorization_error(error);
    }
    if let Some(error) = upload.rejection() {
        return error.response();
    }
    if upstream.status() == StatusCode::SWITCHING_PROTOCOLS {
        if !upgrade {
            return response(StatusCode::BAD_GATEWAY, "Unexpected application upgrade");
        }
        let upgraded = hyper::upgrade::on(&mut upstream);
        let downstream = downstream.expect("requested upgrade");
        let cancel = backend.cancel.clone();
        tasks.spawn(async move {
            let _authorization = authorization;
            let transfer = async {
                let (downstream, upstream) =
                    tokio::try_join!(downstream, upgraded).map_err(std::io::Error::other)?;
                let downstream = waymark_http::LimitedIo::new(TokioIo::new(downstream), upload);
                let mut downstream = AuthorizedIo::new(downstream, gate.clone());
                let mut upstream = AuthorizedIo::new(TokioIo::new(upstream), gate.clone());
                tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await?;
                Ok::<(), std::io::Error>(())
            };
            tokio::select! {biased;_=cancel.cancelled()=>(),_=transfer=>()}
        });
        hop_headers(upstream.headers_mut(), true);
        return upstream.map(|_| Body::empty());
    }
    hop_headers(upstream.headers_mut(), false);
    upstream.map(|body| {
        Body::new(GuardedBody::new(
            body,
            backend.cancel.clone(),
            gate,
            authorization,
        ))
    })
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
            match std::task::ready!(gate.poll(cx, &mut this.waiting, |cx| {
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
