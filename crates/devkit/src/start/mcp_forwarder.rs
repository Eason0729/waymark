//! Agents in T3 Code reach its MCP endpoint over loopback HTTP, the only transport every
//! provider accepts. T3 Code listens on a Unix socket, so this forwards `/mcp` alone to it;
//! `/mcp` checks its own bearer token.
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{convert::Infallible, io, net::Ipv4Addr, path::Path, sync::Arc, time::Duration};
use tokio::net::{TcpListener, UnixStream};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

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
            let socket = self.socket.clone();
            let stop = stop.clone();
            connections.spawn(async move {
                let service = service_fn(move |request| forward(request, socket.clone()));
                let connection = hyper::server::conn::http1::Builder::new()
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
    Ok(match send(request, &socket).await {
        Ok(response) => response.map(BodyExt::boxed),
        Err(_) => status(StatusCode::BAD_GATEWAY),
    })
}

async fn send(
    request: Request<Incoming>,
    socket: &Path,
) -> Result<Response<Incoming>, Box<dyn std::error::Error + Send + Sync>> {
    let stream = UnixStream::connect(socket).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    // Ends once the response body, possibly a long-lived event stream, is done.
    tokio::spawn(connection);
    Ok(sender.send_request(request).await?)
}

fn status(code: StatusCode) -> Response<ResponseBody> {
    let mut response = Response::new(Empty::new().map_err(|never| match never {}).boxed());
    *response.status_mut() = code;
    response
}

#[cfg(test)]
mod tests;
