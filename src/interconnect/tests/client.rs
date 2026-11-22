use super::*;
use crate::protocol::*;
use std::time::SystemTime;
use tokio::io::DuplexStream;
use tokio_util::sync::CancellationToken;

const FAST: Liveness = Liveness {
    ping_interval: Duration::from_millis(100),
    ping_timeout: Duration::from_millis(100),
    dial_timeout: Duration::from_millis(200),
};

/// `Connect` stays open like a live session; `Authenticate` accepts every token.
#[derive(Clone)]
struct Api;
#[tonic::async_trait]
impl Interconnect for Api {
    async fn get_tunnel(
        &self,
        _: tonic::Request<()>,
    ) -> Result<tonic::Response<Tunnel>, tonic::Status> {
        Err(tonic::Status::unimplemented("get_tunnel"))
    }
    async fn add_route(
        &self,
        _: tonic::Request<Route>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented("add_route"))
    }
    async fn connect(
        &self,
        request: tonic::Request<tonic::Streaming<Labels>>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let mut input = request.into_inner();
        while input.message().await?.is_some() {}
        Ok(tonic::Response::new(()))
    }
    async fn authenticate(
        &self,
        _: tonic::Request<Token>,
    ) -> Result<tonic::Response<Authentication>, tonic::Status> {
        Ok(tonic::Response::new(Authentication {
            identity: Some(authentication::Identity::User(crate::protocol::User {
                name: "user".into(),
                admin: false,
            })),
            expires_at: Some((SystemTime::now() + Duration::from_secs(3600)).into()),
        }))
    }
    async fn logout(&self, _: tonic::Request<Token>) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented("logout"))
    }
}

/// Serve `Api` on one end of an in-memory transport and return the other end.
fn serve() -> DuplexStream {
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(InterconnectServer::new(Api))
            .serve_with_incoming(futures_util::stream::iter([Ok::<_, io::Error>(server)])),
    );
    client
}

/// Relay a served transport until `silence`, then hold both ends without moving bytes, as a
/// half-open TCP connection does after the host resumes from suspend.
fn serve_until(silence: CancellationToken) -> DuplexStream {
    let (client, mut relay) = tokio::io::duplex(64 * 1024);
    let mut server = serve();
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut relay, &mut server) => {},
            _ = silence.cancelled() => std::future::pending::<()>().await,
        }
    });
    client
}

async fn authenticate(api: &mut RpcClient) -> Result<(), tonic::Status> {
    api.authenticate(Token {
        token: "token".into(),
    })
    .await
    .map(|_| ())
}

#[tokio::test]
async fn a_silent_transport_fails_its_calls_and_a_new_channel_uses_its_own_io() {
    let silence = CancellationToken::new();
    let mut api = client(
        channel_for_io(FAST, serve_until(silence.clone()))
            .await
            .unwrap(),
    );
    authenticate(&mut api).await.unwrap();
    let mut session = api.clone();
    let session = tokio::spawn(async move {
        session
            .connect(futures_util::stream::pending::<Labels>())
            .await
    });
    tokio::time::sleep(FAST.ping_interval * 2).await;
    assert!(
        !session.is_finished(),
        "answered PINGs keep the session open"
    );
    silence.cancel();
    let ended = tokio::time::timeout(Duration::from_secs(2), session)
        .await
        .expect("the silent transport is detected")
        .unwrap()
        .unwrap_err();
    assert_eq!(ended.code(), tonic::Code::Unavailable);
    assert_eq!(
        authenticate(&mut api).await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
    let mut next = client(channel_for_io(FAST, serve()).await.unwrap());
    authenticate(&mut next).await.unwrap();
}

#[tokio::test]
async fn a_stalled_dial_is_bounded() {
    let failed = bounded::<()>(FAST.dial_timeout, std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(failed.code, ErrorCode::Unavailable);
    assert_eq!(failed.reason, "interconnect_dial_timeout");
}
