//! Agents in T3 Code reach its MCP endpoint over loopback HTTP, the only transport every
//! provider accepts. T3 Code listens on a Unix socket, so this forwards `/mcp` alone to it;
//! `/mcp` checks its own bearer token.
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    io,
    net::Ipv4Addr,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    net::{TcpListener, UnixStream},
    sync::Semaphore,
};
use tokio_util::{
    sync::CancellationToken,
    task::{AbortOnDropHandle, TaskTracker},
};

const MCP_PATH: &str = "/mcp";

type ResponseBody = BoxBody<Bytes, hyper::Error>;

pub(super) struct McpForwarder {
    listener: TcpListener,
    socket: Arc<Path>,
}

impl McpForwarder {
    /// Listen on a free loopback port for requests to T3 Code at `socket`.
    pub async fn bind(socket: &Path) -> io::Result<Self> {
        Ok(Self {
            listener: TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?,
            socket: socket.into(),
        })
    }

    /// The MCP endpoint T3 Code hands to agents.
    pub fn endpoint(&self) -> io::Result<String> {
        Ok(format!("http://{}{MCP_PATH}", self.listener.local_addr()?))
    }

    pub async fn run(self, stop: CancellationToken) {
        let connections = TaskTracker::new();
        let capacity = Arc::new(Semaphore::new(128));
        loop {
            let stream = tokio::select! {
                () = stop.cancelled() => break,
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        eprintln!("MCP forwarder: {error}");
                        // Out of descriptors: wait instead of spinning.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            let Ok(permit) = capacity.clone().try_acquire_owned() else {
                continue;
            };
            let socket = self.socket.clone();
            let stop = stop.clone();
            connections.spawn(async move {
                let _permit = permit;
                let service = service_fn(move |request| forward(request, socket.clone()));
                let connection = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(10))
                    .max_buf_size(32 * 1024)
                    .serve_connection(TokioIo::new(stream), service);
                tokio::select! {
                    _ = connection => (),
                    () = stop.cancelled() => (),
                }
            });
        }
        connections.close();
        connections.wait().await;
    }
}

async fn forward(
    request: Request<Incoming>,
    socket: Arc<Path>,
) -> Result<Response<ResponseBody>, Infallible> {
    if request.uri().path() != MCP_PATH {
        return Ok(status(StatusCode::NOT_FOUND));
    }
    Ok(
        match tokio::time::timeout(Duration::from_secs(60), send(request, &socket)).await {
            Ok(Ok(response)) => response.map(BodyExt::boxed),
            Ok(Err(_)) => status(StatusCode::BAD_GATEWAY),
            Err(_) => status(StatusCode::GATEWAY_TIMEOUT),
        },
    )
}

async fn send(
    request: Request<Incoming>,
    socket: &Path,
) -> Result<Response<UpstreamBody>, Box<dyn std::error::Error + Send + Sync>> {
    let stream = UnixStream::connect(socket).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let driver = AbortOnDropHandle::new(tokio::spawn(connection));
    Ok(sender
        .send_request(request)
        .await?
        .map(|inner| UpstreamBody {
            inner,
            _driver: driver,
        }))
}

struct UpstreamBody {
    inner: Incoming,
    _driver: AbortOnDropHandle<Result<(), hyper::Error>>,
}

impl hyper::body::Body for UpstreamBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, hyper::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

fn status(code: StatusCode) -> Response<ResponseBody> {
    let mut response = Response::new(Empty::new().map_err(|never| match never {}).boxed());
    *response.status_mut() = code;
    response
}

#[cfg(test)]
mod tests;
