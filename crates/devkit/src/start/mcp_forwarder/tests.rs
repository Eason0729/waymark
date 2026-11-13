use super::*;
use crate::test_support::scratch_directory;
use http_body_util::Full;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixListener},
};

async fn echo(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let line = format!("{} {}", request.method(), request.uri());
    Ok(Response::new(Full::new(Bytes::from(line))))
}

/// A backend that answers every request with its request line.
async fn echo_backend(socket: &Path) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(socket).unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let connection = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service_fn(echo));
            tokio::spawn(connection);
        }
    })
}

async fn get(endpoint: &str, path: &str) -> String {
    let address = endpoint
        .strip_prefix("http://")
        .and_then(|rest| rest.strip_suffix(MCP_PATH))
        .unwrap();
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

#[tokio::test]
async fn forwards_only_the_mcp_path() {
    let directory = scratch_directory();
    let socket = directory.path().join("t3.sock");
    let backend = echo_backend(&socket).await;
    let forwarder = McpForwarder::bind(&socket).await.unwrap();
    let endpoint = forwarder.endpoint().unwrap();
    let stop = CancellationToken::new();
    let running = tokio::spawn(forwarder.run(stop.clone()));

    let mcp = get(&endpoint, "/mcp?session=1").await;
    assert!(mcp.starts_with("HTTP/1.1 200"), "{mcp}");
    assert!(mcp.ends_with("GET /mcp?session=1"), "{mcp}");
    for path in [
        "/",
        "/api/auth/session",
        "/mcp/x",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let response = get(&endpoint, path).await;
        assert!(response.starts_with("HTTP/1.1 404"), "{path}: {response}");
    }

    stop.cancel();
    running.await.unwrap();
    backend.abort();
}

#[tokio::test]
async fn reports_an_unreachable_socket_as_bad_gateway() {
    let directory = scratch_directory();
    let forwarder = McpForwarder::bind(&directory.path().join("missing.sock"))
        .await
        .unwrap();
    let endpoint = forwarder.endpoint().unwrap();
    let stop = CancellationToken::new();
    let running = tokio::spawn(forwarder.run(stop.clone()));
    let response = get(&endpoint, "/mcp").await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    stop.cancel();
    running.await.unwrap();
}
