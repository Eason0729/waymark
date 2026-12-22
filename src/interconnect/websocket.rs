use std::{
    io,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};

use crate::interconnect::core_authentication;
use bytes::{Buf, Bytes};
use futures_util::{Sink, Stream};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{self, Message, protocol::WebSocketConfig},
};

pub const SUBPROTOCOL: &str = "waymark.interconnect.v1";
pub const PATH: &str = "/interconnect";
pub const VERSION_HEADER: &str = "waymark-interconnect-version";
pub const VERSION: &str = "1";
const CHUNK: usize = 64 * 1024;

pub(crate) fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(CHUNK))
        .max_frame_size(Some(CHUNK))
        .write_buffer_size(0)
        .max_write_buffer_size(CHUNK * 2)
}

/// Presents binary WebSocket messages as the ordered byte stream carrying gRPC HTTP/2.
/// Partial reads retain unread bytes; WebSocket message boundaries do not delimit RPC messages.
pub struct WebSocketIo<S> {
    socket: WebSocketStream<S>,
    buffered: Bytes,
    closed: bool,
    needs_flush: bool,
    cancellation: Option<tokio_util::sync::CancellationToken>,
    cancelled: Option<futures_util::future::BoxFuture<'static, ()>>,
    _guard: Option<tokio_util::sync::DropGuard>,
}

impl<S> WebSocketIo<S> {
    pub(crate) fn with_cancellation(mut self, cancel: tokio_util::sync::CancellationToken) -> Self {
        self._guard = Some(cancel.clone().drop_guard());
        self.cancelled = Some(Box::pin(cancel.clone().cancelled_owned()));
        self.cancellation = Some(cancel);
        self
    }
    pub fn new(socket: WebSocketStream<S>) -> Self {
        Self {
            socket,
            buffered: Bytes::new(),
            closed: false,
            needs_flush: false,
            cancellation: None,
            cancelled: None,
            _guard: None,
        }
    }
}

fn io_error(error: tungstenite::Error) -> io::Error {
    io::Error::other(error)
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WebSocketIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.cancellation.as_ref().is_some_and(|c| c.is_cancelled()) {
            this.cancelled = None;
            return Poll::Ready(Ok(()));
        }
        if this
            .cancelled
            .as_mut()
            .is_some_and(|f| f.as_mut().poll(cx).is_ready())
        {
            this.cancelled = None;
            return Poll::Ready(Ok(()));
        }
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..32 {
            if !this.buffered.is_empty() {
                let count = out.remaining().min(this.buffered.len());
                out.put_slice(&this.buffered[..count]);
                this.buffered.advance(count);
                return Poll::Ready(Ok(()));
            }
            if this.needs_flush {
                std::task::ready!(Pin::new(&mut this.socket).poll_flush(cx)).map_err(io_error)?;
                this.needs_flush = false;
            }
            if this.closed {
                return Pin::new(&mut this.socket).poll_flush(cx).map_err(io_error);
            }
            match std::task::ready!(Pin::new(&mut this.socket).poll_next(cx)) {
                Some(Ok(Message::Binary(bytes))) => this.buffered = bytes,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                    this.needs_flush = true;
                }
                Some(Ok(Message::Close(_))) => this.closed = true,
                None => return Poll::Ready(Ok(())),
                Some(Err(error)) => return Poll::Ready(Err(io_error(error))),
                Some(Ok(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "interconnect requires binary WebSocket messages",
                    )));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WebSocketIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed || this.cancellation.as_ref().is_some_and(|c| c.is_cancelled()) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        std::task::ready!(Pin::new(&mut this.socket).poll_ready(cx)).map_err(io_error)?;
        let count = bytes.len().min(CHUNK);
        Pin::new(&mut this.socket)
            .start_send(Message::Binary(Bytes::copy_from_slice(&bytes[..count])))
            .map_err(io_error)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket)
            .poll_flush(cx)
            .map_err(io_error)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket)
            .poll_close(cx)
            .map_err(io_error)
    }
}

/// Why [`dial`] failed.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    #[error(transparent)]
    WebSocket(#[from] tungstenite::Error),
    /// The server accepted the upgrade without proving it holds the installation secret.
    #[error("Core authentication failed")]
    CoreAuthenticationFailed,
}

static TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

fn client_tls() -> Result<Arc<rustls::ClientConfig>, tungstenite::Error> {
    if let Some(config) = TLS_CONFIG.get() {
        return Ok(config.clone());
    }
    let config = Arc::new(
        crate::tls::prefer_pq_client_config()
            .map_err(|error| tungstenite::Error::Io(io::Error::other(error)))?,
    );
    Ok(TLS_CONFIG.get_or_init(|| config).clone())
}

/// Open the Interconnect WebSocket, authenticating Core with `installation_secret`.
pub async fn dial(
    url: &str,
    access_token: &str,
    installation_secret: &str,
) -> Result<WebSocketIo<tokio_tungstenite::MaybeTlsStream<TcpStream>>, DialError> {
    use tungstenite::client::IntoClientRequest;
    let challenge = core_authentication::challenge();
    let mut request = url.into_client_request()?;
    request.headers_mut().insert(
        "sec-websocket-protocol",
        http::HeaderValue::from_static(SUBPROTOCOL),
    );
    request
        .headers_mut()
        .insert(VERSION_HEADER, http::HeaderValue::from_static(VERSION));
    request.headers_mut().insert(
        core_authentication::CHALLENGE_HEADER,
        http::HeaderValue::from_str(&challenge).expect("Base64URL header value"),
    );
    request.headers_mut().insert(
        "authorization",
        format!("Waymark {access_token}").parse().map_err(|_| {
            tungstenite::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "access_token_invalid",
            ))
        })?,
    );
    let connector = if request.uri().scheme_str() == Some("wss") {
        Some(tokio_tungstenite::Connector::Rustls(client_tls()?))
    } else {
        Some(tokio_tungstenite::Connector::Plain)
    };
    let (socket, response) =
        // Disable Nagle so small HTTP/2 HEADERS/DATA frames do not stall waiting for ACKs.
        tokio_tungstenite::connect_async_tls_with_config(request, Some(config()), true, connector)
            .await?;
    if response
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        != Some(SUBPROTOCOL)
        || response
            .headers()
            .get(VERSION_HEADER)
            .and_then(|v| v.to_str().ok())
            != Some(VERSION)
    {
        return Err(tungstenite::Error::Protocol(
            tungstenite::error::ProtocolError::SecWebSocketSubProtocolError(
                tungstenite::error::SubProtocolError::NoSubProtocol,
            ),
        )
        .into());
    }
    let proof = response
        .headers()
        .get(core_authentication::PROOF_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !core_authentication::verify(installation_secret, &challenge, proof) {
        return Err(DialError::CoreAuthenticationFailed);
    }
    Ok(WebSocketIo::new(socket))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

    const TEST_SECRET: &str = "installation-secret";

    #[allow(clippy::result_large_err)]
    fn handshake_response(req: &Request, mut res: Response) -> Result<Response, ErrorResponse> {
        let challenge = req
            .headers()
            .get(core_authentication::CHALLENGE_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        let proof = core_authentication::proof(TEST_SECRET, challenge);
        res.headers_mut().insert(
            "sec-websocket-protocol",
            http::HeaderValue::from_static(SUBPROTOCOL),
        );
        res.headers_mut()
            .insert(VERSION_HEADER, http::HeaderValue::from_static(VERSION));
        res.headers_mut().insert(
            core_authentication::PROOF_HEADER,
            http::HeaderValue::from_str(&proof).unwrap(),
        );
        Ok(res)
    }

    #[tokio::test]
    async fn dial_disables_nagle() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ws = tokio_tungstenite::accept_hdr_async(stream, handshake_response)
                .await
                .unwrap();
        });

        let io = dial(&format!("ws://{addr}{PATH}"), "access-token", TEST_SECRET)
            .await
            .unwrap();
        let tokio_tungstenite::MaybeTlsStream::Plain(tcp) = io.socket.get_ref() else {
            panic!("expected plain TCP stream for loopback ws://");
        };
        assert!(tcp.nodelay().unwrap());
        drop(io);
        server.await.unwrap();
    }
}
