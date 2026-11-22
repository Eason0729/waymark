use super::*;
use crate::protocol::*;
use std::time::{Duration, SystemTime};

/// `Authenticate` names the user after the connection's access token.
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
        _: tonic::Request<tonic::Streaming<Labels>>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented("connect"))
    }
    async fn authenticate(
        &self,
        request: tonic::Request<Token>,
    ) -> Result<tonic::Response<Authentication>, tonic::Status> {
        let context = CallContext::from_request(&request)?;
        Ok(tonic::Response::new(Authentication {
            identity: Some(authentication::Identity::User(User {
                name: context.access_token.unwrap_or_default(),
                admin: false,
            })),
            expires_at: Some((SystemTime::now() + Duration::from_secs(3600)).into()),
        }))
    }
    async fn logout(&self, _: tonic::Request<Token>) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented("logout"))
    }
}

#[tokio::test]
async fn serving_ends_when_the_client_disconnects() {
    let (server, client) = tokio::io::duplex(64 * 1024);
    let config = Some(websocket::config());
    let server =
        WebSocketStream::from_raw_socket(server, tungstenite::protocol::Role::Server, config).await;
    let client =
        WebSocketStream::from_raw_socket(client, tungstenite::protocol::Role::Client, config).await;
    let mut context = CallContext::anonymous();
    context.access_token = Some("connection".into());
    let served = tokio::spawn(serve_rpc(Api, context, server));

    let connection =
        crate::interconnect::client::connect_socket(websocket::WebSocketIo::new(client))
            .await
            .unwrap();
    let mut api = connection.client.clone();
    let identity = api
        .authenticate(Token {
            token: "token".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .identity;
    assert!(matches!(
        identity,
        Some(authentication::Identity::User(User { name, .. })) if name == "connection"
    ));

    connection.closed.cancel();
    drop((connection, api));
    tokio::time::timeout(Duration::from_secs(2), served)
        .await
        .expect("serving ends with the connection")
        .unwrap()
        .ok();
}
