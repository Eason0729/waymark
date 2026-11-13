//! Generated Interconnect clients using an in-process service or a WebSocket channel.
//!
//! A WebSocket channel can outlive its transport without seeing an error: after the host
//! resumes from suspend, the TCP connection to Core may be half-open. HTTP/2 PINGs detect it,
//! which fails pending calls with UNAVAILABLE; the next call dials again.
use crate::installation::{self, Installation};
use crate::websocket::WebSocketIo;
use hyper_util::rt::TokioIo;
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_tungstenite::{MaybeTlsStream, tungstenite};
use tonic::transport::{Channel, Endpoint};
use tower::{Service, ServiceExt, util::BoxCloneSyncService};
use url::Url;
use waymark_protocol::{
    ErrorCode, InstallationAccessToken, OperationError,
    interconnect_server::{Interconnect, InterconnectServer},
};

/// The generated Tonic client with a shared service type for direct and WebSocket calls.
pub type InterconnectClient = waymark_protocol::interconnect_client::InterconnectClient<
    BoxCloneSyncService<
        http::Request<tonic::body::Body>,
        http::Response<tonic::body::Body>,
        tonic::Status,
    >,
>;

fn client<S>(service: S) -> InterconnectClient
where
    S: Service<http::Request<tonic::body::Body>, Response = http::Response<tonic::body::Body>>
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    InterconnectClient::new(BoxCloneSyncService::new(
        service.map_err(|_| tonic::Status::unavailable("interconnect_transport_failed")),
    ))
}

/// Call the generated server directly, without opening a socket.
pub fn in_process<S: Interconnect>(service: S) -> InterconnectClient {
    client(InterconnectServer::new(service))
}

fn invalid_url() -> OperationError {
    OperationError::new(ErrorCode::InvalidArgument, "interconnect_url_invalid")
}

fn validate_url(uri: &http::Uri) -> Result<(), OperationError> {
    let loopback = matches!(uri.host(), Some("127.0.0.1" | "[::1]" | "::1"));
    if !(uri.scheme_str() == Some("wss") || (uri.scheme_str() == Some("ws") && loopback))
        || uri.path() != crate::websocket::PATH
        || uri.query().is_some()
        || uri.authority().is_none()
    {
        return Err(invalid_url());
    }
    Ok(())
}

/// How quickly a WebSocket channel notices a transport that stopped answering.
#[derive(Clone, Copy)]
struct Liveness {
    /// Idle time before the channel sends an HTTP/2 PING.
    ping_interval: Duration,
    /// Time a PING may stay unanswered before the channel closes the transport.
    ping_timeout: Duration,
    /// Bound on one dial, including token refresh, TCP, TLS and the WebSocket handshake.
    /// An abandoned refresh is safe to repeat: its `request_id` is saved before it is sent.
    dial_timeout: Duration,
}

/// Tokio timers stop during suspend, so a half-open transport closes within
/// `ping_interval + ping_timeout` after resume.
const LIVENESS: Liveness = Liveness {
    ping_interval: Duration::from_secs(10),
    ping_timeout: Duration::from_secs(5),
    dial_timeout: Duration::from_secs(20),
};

impl Liveness {
    fn endpoint(self) -> Endpoint {
        Endpoint::from_static("http://interconnect.invalid")
            .http2_keep_alive_interval(self.ping_interval)
            .keep_alive_timeout(self.ping_timeout)
            .keep_alive_while_idle(true)
    }

    /// Tonic connector that gives up on a dial after `dial_timeout`.
    fn connector<D, F, T>(
        self,
        dial: D,
    ) -> impl Service<http::Uri, Response = TokioIo<T>, Error = io::Error, Future: Send + 'static>
    + Clone
    + Send
    + 'static
    where
        D: Fn() -> F + Clone + Send + 'static,
        F: Future<Output = io::Result<T>> + Send + 'static,
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        tower::service_fn(move |_| bounded_dial(self.dial_timeout, dial()))
    }

    /// A channel that dials on its first call and again after its transport closes.
    fn lazy_channel<D, F, T>(self, dial: D) -> Channel
    where
        D: Fn() -> F + Clone + Send + 'static,
        F: Future<Output = io::Result<T>> + Send + 'static,
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.endpoint()
            .connect_with_connector_lazy(self.connector(dial))
    }
}

async fn bounded_dial<T>(
    limit: Duration,
    dial: impl Future<Output = io::Result<T>>,
) -> io::Result<TokioIo<T>> {
    let Ok(transport) = tokio::time::timeout(limit, dial).await else {
        tracing::warn!("Interconnect dial timed out");
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "interconnect_dial_timeout",
        ));
    };
    transport.map(TokioIo::new)
}

/// Dial the Interconnect WebSocket with a fixed access token.
fn dial_websocket(
    url: String,
    access_token: String,
) -> impl Fn() -> futures_util::future::BoxFuture<
    'static,
    io::Result<WebSocketIo<MaybeTlsStream<TcpStream>>>,
> + Clone
+ Send
+ 'static {
    move || {
        let url = url.clone();
        let access_token = access_token.clone();
        Box::pin(async move {
            crate::websocket::dial(&url, &access_token)
                .await
                .map_err(io::Error::other)
        })
    }
}

/// Retain a reconnecting channel; the caller reopens an ended Connect invocation.
pub fn connect_websocket_lazy(
    uri: http::Uri,
    access_token: String,
) -> Result<InterconnectClient, OperationError> {
    validate_url(&uri)?;
    Ok(client(LIVENESS.lazy_channel(dial_websocket(
        uri.to_string(),
        access_token,
    ))))
}

pub async fn connect_websocket(
    url: impl Into<String>,
    access_token: String,
) -> Result<InterconnectClient, OperationError> {
    let url = url.into();
    let uri: http::Uri = url.parse().map_err(|_| invalid_url())?;
    validate_url(&uri)?;
    let channel: Channel = LIVENESS
        .endpoint()
        .connect_with_connector(LIVENESS.connector(dial_websocket(url, access_token)))
        .await
        .map_err(|_| OperationError::new(ErrorCode::Unavailable, "transport_unavailable"))?;
    Ok(client(channel))
}

/// Refresh only when opening a transport requires it. Healthy connections outlive token expiry.
/// The channel owns the installation file lock until all of its handles are dropped.
pub async fn connect_installation(
    mut installation: Installation,
) -> Result<(InterconnectClient, InstallationAccessToken), OperationError> {
    let access_token = installation
        .access_token()
        .await
        .map_err(installation_error)?;
    let url = interconnect_url(installation.core_url())?;
    let installation = Arc::new(tokio::sync::Mutex::new(installation));
    let rejection = RejectionLatch::default();
    let transport_rejection = rejection.clone();
    let channel = LIVENESS.lazy_channel(move || {
        dial_installation(
            installation.clone(),
            url.clone(),
            transport_rejection.clone(),
        )
    });
    // HTTP/2 otherwise hides an upgrade rejection behind UNAVAILABLE, causing endless retries.
    let service = tower::service_fn(move |request: http::Request<tonic::body::Body>| {
        let channel = channel.clone();
        let rejection = rejection.clone();
        async move {
            if rejection.is_set() {
                return Err(access_token_rejected());
            }
            channel
                .oneshot(request)
                .await
                .map_err(|_| rejection.transport_status())
        }
    });
    Ok((
        InterconnectClient::new(BoxCloneSyncService::new(service)),
        access_token,
    ))
}

/// The Interconnect WebSocket URL on the installation's Core origin.
fn interconnect_url(core: &Url) -> Result<Url, OperationError> {
    let mut url = core
        .join(crate::websocket::PATH)
        .map_err(|_| invalid_url())?;
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(scheme).expect("WebSocket scheme");
    let uri: http::Uri = url.as_str().parse().map_err(|_| invalid_url())?;
    validate_url(&uri)?;
    Ok(url)
}

/// Open one WebSocket with a current access token, recording any rejection.
async fn dial_installation(
    installation: Arc<tokio::sync::Mutex<Installation>>,
    url: Url,
    rejection: RejectionLatch,
) -> io::Result<WebSocketIo<MaybeTlsStream<TcpStream>>> {
    let access_token = installation
        .lock()
        .await
        .access_token()
        .await
        .map_err(|error| {
            tracing::warn!(%error, "Could not obtain an Interconnect access token");
            if matches!(error, installation::Error::Rejected(401 | 403 | 410)) {
                rejection.set();
            }
            io::Error::other(installation_error(error))
        })?;
    let result = crate::websocket::dial(url.as_str(), &access_token.access_token).await;
    match &result {
        Ok(_) => tracing::info!(%url, "Interconnect WebSocket connected"),
        Err(tungstenite::Error::Http(response)) => {
            let status = response.status();
            tracing::warn!(%url, %status, "Core refused the Interconnect WebSocket");
            if matches!(status.as_u16(), 401 | 403) {
                rejection.set();
            }
        }
        Err(error) => tracing::warn!(%url, %error, "Could not reach Core's Interconnect WebSocket"),
    }
    result.map_err(io::Error::other)
}

/// Set once Core rejects the installation access token; it is never cleared.
#[derive(Clone, Default)]
struct RejectionLatch(Arc<AtomicBool>);

impl RejectionLatch {
    fn set(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// Report an access token rejection when the transport saw one.
    fn transport_status(&self) -> tonic::Status {
        if self.is_set() {
            access_token_rejected()
        } else {
            tonic::Status::unavailable("interconnect_transport_failed")
        }
    }
}

fn access_token_rejected() -> tonic::Status {
    tonic::Status::unauthenticated("access_token_rejected")
}

fn installation_error(error: installation::Error) -> OperationError {
    OperationError::new(ErrorCode::Unavailable, error.to_string())
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
#[path = "tests/client.rs"]
mod tests;
