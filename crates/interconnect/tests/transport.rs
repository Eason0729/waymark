#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, client::IntoClientRequest},
};
use waymark_interconnect::{
    connect_websocket,
    websocket::{self, WebSocketIo},
};
use waymark_protocol::ErrorCode;

async fn pair() -> (WebSocketIo<DuplexStream>, WebSocketStream<DuplexStream>) {
    let (server, client) = tokio::io::duplex(1024);
    let mut request = "ws://localhost/interconnect".into_client_request().unwrap();
    request.headers_mut().insert(
        "sec-websocket-protocol",
        websocket::SUBPROTOCOL.parse().unwrap(),
    );
    request
        .headers_mut()
        .insert(websocket::VERSION_HEADER, "1".parse().unwrap());
    let (server, client) = tokio::join!(
        websocket::accept(server),
        tokio_tungstenite::client_async(request, client)
    );
    (server.unwrap(), client.unwrap().0)
}

#[tokio::test]
async fn byte_adapter_preserves_large_payloads_across_messages_and_partial_reads() {
    let (mut server, client) = pair().await;
    let mut client = WebSocketIo::new(client);
    let expected: Vec<_> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
    let read = async {
        let mut received = Vec::new();
        let mut buffer = [0u8; 137];
        while received.len() < expected.len() {
            let count = server.read(&mut buffer).await.unwrap();
            assert_ne!(count, 0);
            received.extend_from_slice(&buffer[..count]);
        }
        assert_eq!(received, expected);
    };
    let write = async {
        client.write_all(&expected).await.unwrap();
        client.flush().await.unwrap();
    };
    tokio::join!(read, write);
}

#[tokio::test]
async fn ping_is_answered_without_becoming_grpc_bytes() {
    let (mut server, mut client) = pair().await;
    let reader = async {
        let mut bytes = [0u8; 3];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"abc");
    };
    let writer = async {
        client
            .send(Message::Ping(b"alive".as_slice().into()))
            .await
            .unwrap();
        client
            .send(Message::Binary(b"abc".as_slice().into()))
            .await
            .unwrap();
        let pong = client.next().await.unwrap().unwrap();
        assert!(matches!(pong,Message::Pong(ref bytes) if bytes.as_ref()==b"alive"));
    };
    tokio::join!(reader, writer);
}

#[tokio::test]
async fn text_messages_are_rejected_by_the_byte_transport() {
    let (mut server, mut client) = pair().await;
    let mut bytes = [0u8; 1];
    let (read, write) = tokio::join!(
        server.read(&mut bytes),
        client.send(Message::Text("invalid".into()))
    );
    write.unwrap();
    assert_eq!(read.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn close_frame_ends_the_byte_stream() {
    let (mut server, mut client) = pair().await;
    let mut bytes = [0u8; 1];
    let (read, close) = tokio::join!(server.read(&mut bytes), client.close(None));
    close.unwrap();
    assert_eq!(read.unwrap(), 0);
}

#[tokio::test]
async fn handshake_rejects_wrong_path_or_missing_subprotocol() {
    for url in ["ws://localhost/other", "ws://localhost/interconnect"] {
        let (server, client) = tokio::io::duplex(1024);
        let (server, client) = tokio::join!(
            websocket::accept(server),
            tokio_tungstenite::client_async(url, client)
        );
        assert!(server.is_err());
        assert!(client.is_err());
    }
}

#[tokio::test]
async fn public_transport_requires_wss_and_the_protocol_path() {
    for url in [
        "ws://example.com/interconnect",
        "https://example.com/interconnect",
        "wss://example.com/other",
    ] {
        let error = connect_websocket(url, "test".into(), "test".into())
            .await
            .expect_err("invalid URL accepted");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
    }
}
