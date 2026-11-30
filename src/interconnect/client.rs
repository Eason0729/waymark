//! Generated Interconnect clients using an in-process service or one authenticated WebSocket.
use crate::interconnect::installation::{self, Installation};
use crate::interconnect::websocket::{DialError, WebSocketIo};
use crate::protocol::{
    CallContext, ErrorCode, OperationError,
    interconnect_server::{Interconnect, InterconnectServer},
};
use hyper_util::rt::TokioIo;
use std::{
    io,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_tungstenite::{MaybeTlsStream, tungstenite};
use tokio_util::sync::CancellationToken;
use tonic::transport::{Channel, Endpoint};
use tower::{Service, ServiceExt, util::BoxCloneSyncService};
use url::Url;

type RpcService = BoxCloneSyncService<
    http::Request<tonic::body::Body>,
    http::Response<tonic::body::Body>,
    tonic::Status,
>;
pub type RpcClient = crate::protocol::interconnect_client::InterconnectClient<RpcService>;

/// The RPC client and the close notification for the WebSocket it uses.
#[derive(Debug)]
pub struct Connection {
    pub client: RpcClient,
    pub closed: CancellationToken,
}

#[derive(Clone)]
pub struct Connector(Transport);

#[derive(Clone)]
enum Transport {
    Local(RpcClient),
    Remote(Arc<Remote>),
}

struct Remote {
    installation: tokio::sync::Mutex<Installation>,
    url: Url,
    rejection: OnceLock<OperationError>,
}

impl From<RpcClient> for Connector {
    fn from(client: RpcClient) -> Self {
        Self(Transport::Local(client))
    }
}

impl Connector {
    pub fn for_installation(installation: Installation) -> Result<Self, OperationError> {
        let url = interconnect_url(installation.core_url())?;
        Ok(Self(Transport::Remote(Arc::new(Remote {
            installation: tokio::sync::Mutex::new(installation),
            url,
            rejection: OnceLock::new(),
        }))))
    }

    pub async fn open(&self) -> Result<Connection, OperationError> {
        let remote = match &self.0 {
            Transport::Local(client) => {
                return Ok(Connection {
                    client: client.clone(),
                    closed: CancellationToken::new(),
                });
            }
            Transport::Remote(remote) => remote,
        };
        if let Some(error) = remote.rejection.get() {
            return Err(error.clone());
        }
        let socket = bounded(LIVENESS.dial_timeout, dial_installation(remote)).await?;
        connect_socket(socket).await
    }
}

fn client<S>(service: S) -> RpcClient
where
    S: Service<http::Request<tonic::body::Body>, Response = http::Response<tonic::body::Body>>
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    RpcClient::new(BoxCloneSyncService::new(service.map_err(|_| {
        tonic::Status::unavailable("interconnect_transport_failed")
    })))
}

/// Call the generated server directly, without opening a socket.
pub fn in_process<S: Interconnect>(service: S) -> RpcClient {
    client(InterconnectServer::new(service))
}

/// Supply Core's local credential only to the in-process server.
pub fn in_process_core(
    core: crate::management::Core,
    access_token: crate::protocol::InstallationAccessToken,
) -> RpcClient {
    client(in_process_core_server(core, access_token))
}

pub(crate) fn in_process_core_server(
    core: crate::management::Core,
    access_token: crate::protocol::InstallationAccessToken,
) -> impl Service<
    http::Request<tonic::body::Body>,
    Response = http::Response<tonic::body::Body>,
    Error = std::convert::Infallible,
    Future: Send,
> + Clone
+ Send
+ Sync
+ 'static {
    tower::ServiceBuilder::new()
        .map_request(move |mut request: http::Request<tonic::body::Body>| {
            let mut context = request
                .extensions()
                .get::<CallContext>()
                .cloned()
                .unwrap_or_else(CallContext::anonymous);
            context.access_token = Some(access_token.access_token.clone());
            request.extensions_mut().insert(context);
            request
        })
        .service(InterconnectServer::new(core))
}

fn invalid_url() -> OperationError {
    OperationError::new(ErrorCode::InvalidArgument, "interconnect_url_invalid")
}

fn validate_url(uri: &http::Uri) -> Result<(), OperationError> {
    let loopback = uri.host().is_some_and(crate::interconnect::is_loopback);
    if !(uri.scheme_str() == Some("wss") || (uri.scheme_str() == Some("ws") && loopback))
        || uri.path() != crate::interconnect::websocket::PATH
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
}

async fn bounded<T>(
    limit: Duration,
    work: impl Future<Output = Result<T, OperationError>>,
) -> Result<T, OperationError> {
    tokio::time::timeout(limit, work)
        .await
        .map_err(|_| OperationError::new(ErrorCode::Unavailable, "interconnect_dial_timeout"))?
}

pub(super) async fn connect_socket<S>(socket: WebSocketIo<S>) -> Result<Connection, OperationError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let closed = CancellationToken::new();
    let channel = channel_for_io(LIVENESS, socket.with_cancellation(closed.clone())).await?;
    Ok(Connection {
        client: client(channel),
        closed,
    })
}

/// Tonic may try to reconnect a channel. Only the caller can open the next WebSocket.
async fn channel_for_io<T>(liveness: Liveness, io: T) -> Result<Channel, OperationError>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let mut io = Some(io);
    let endpoint = liveness.endpoint();
    let connect = endpoint.connect_with_connector(tower::service_fn(move |_| {
        std::future::ready(
            io.take()
                .map(TokioIo::new)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected)),
        )
    }));
    bounded(liveness.dial_timeout, async {
        connect
            .await
            .map_err(|_| OperationError::new(ErrorCode::Unavailable, "transport_unavailable"))
    })
    .await
}

/// Dial `url` with fixed credentials. Edge and Devkit dial through [`Connector`], which refreshes
/// the access token; tests dial a server directly.
#[doc(hidden)]
pub async fn connect_websocket(
    url: impl Into<String>,
    access_token: String,
    installation_secret: String,
) -> Result<RpcClient, OperationError> {
    let url = url.into();
    let uri: http::Uri = url.parse().map_err(|_| invalid_url())?;
    validate_url(&uri)?;
    let socket = bounded(LIVENESS.dial_timeout, async {
        crate::interconnect::websocket::dial(&url, &access_token, &installation_secret)
            .await
            .map_err(|error| dial_refusal(&error).unwrap_or_else(transport_failure))
    })
    .await?;
    Ok(connect_socket(socket).await?.client)
}

/// The Interconnect WebSocket URL on the installation's Core origin.
fn interconnect_url(core: &Url) -> Result<Url, OperationError> {
    let mut url = core
        .join(crate::interconnect::websocket::PATH)
        .map_err(|_| invalid_url())?;
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(scheme).expect("WebSocket scheme");
    let uri: http::Uri = url.as_str().parse().map_err(|_| invalid_url())?;
    validate_url(&uri)?;
    Ok(url)
}

/// Open one WebSocket with current credentials, authenticating Core. Records a failure that
/// dialing again cannot fix.
async fn dial_installation(
    remote: &Remote,
) -> Result<WebSocketIo<MaybeTlsStream<TcpStream>>, OperationError> {
    let mut force = false;
    loop {
        let (access_token, installation_secret) = credentials(&remote.installation, force)
            .await
            .map_err(|error| {
                let refusal = credential_refusal(&error);
                if let Some(refusal) = &refusal {
                    let _ = remote.rejection.set(refusal.clone());
                }
                refusal.unwrap_or_else(|| {
                    OperationError::new(ErrorCode::Unavailable, error.to_string())
                })
            })?;
        match crate::interconnect::websocket::dial(
            remote.url.as_str(),
            &access_token,
            &installation_secret,
        )
        .await
        {
            Ok(socket) => return Ok(socket),
            Err(DialError::WebSocket(tungstenite::Error::Http(response)))
                if !force && response.status().as_u16() == 401 =>
            {
                force = true;
            }
            Err(error) => {
                tracing::warn!(url = %remote.url, %error, "Could not open the Interconnect WebSocket");
                let refusal = dial_refusal(&error);
                if let Some(refusal) = &refusal {
                    let _ = remote.rejection.set(refusal.clone());
                }
                return Err(refusal.unwrap_or_else(transport_failure));
            }
        }
    }
}

async fn credentials(
    installation: &tokio::sync::Mutex<Installation>,
    force: bool,
) -> Result<(String, String), installation::Error> {
    let mut installation = installation.lock().await;
    let access_token = installation.get_access_token(force).await?.access_token;
    let installation_secret = installation
        .installation_secret()
        .ok_or(installation::Error::InvalidState)?;
    Ok((access_token, installation_secret.to_owned()))
}

fn credential_refusal(error: &installation::Error) -> Option<OperationError> {
    match error {
        installation::Error::Rejected(401 | 403 | 410) => Some(access_token_rejected()),
        installation::Error::InvalidCore | installation::Error::InvalidState => Some(
            OperationError::new(ErrorCode::FailedPrecondition, error.to_string()),
        ),
        installation::Error::CoreAuthenticationFailed => Some(core_authentication_failed()),
        _ => None,
    }
}

fn dial_refusal(error: &DialError) -> Option<OperationError> {
    match error {
        DialError::WebSocket(tungstenite::Error::Http(response))
            if matches!(response.status().as_u16(), 401 | 403) =>
        {
            Some(access_token_rejected())
        }
        DialError::CoreAuthenticationFailed => Some(core_authentication_failed()),
        DialError::WebSocket(_) => None,
    }
}

fn access_token_rejected() -> OperationError {
    OperationError::new(ErrorCode::Unauthenticated, "access_token_rejected")
}

fn core_authentication_failed() -> OperationError {
    OperationError::new(ErrorCode::Unavailable, "core_authentication_failed")
}

fn transport_failure() -> OperationError {
    OperationError::new(ErrorCode::Unavailable, "interconnect_transport_failed")
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
#[path = "tests/client.rs"]
mod tests;
