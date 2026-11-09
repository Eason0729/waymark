//! Authenticated HTTP upgrade and gRPC over the resulting WebSocket.
use crate::websocket;
use axum::{Router, body::Body, routing::get};
use futures_util::StreamExt;
use http::{Request, Response, StatusCode, header};
use hyper_util::rt::TokioIo;
use std::io;
use tokio_tungstenite::{WebSocketStream, tungstenite};
use waymark_http::{LimitedIo, RateLimiter};
use waymark_protocol::interconnect_server::InterconnectServer;
use waymark_protocol::{CallContext, ClientAuthentication, Interconnect};
pub fn router<T: Interconnect + ClientAuthentication + Clone>(
    service: T,
    limiter: RateLimiter,
) -> Router {
    Router::new().route(
        websocket::PATH,
        get(move |request: Request<Body>| upgrade(service.clone(), limiter.clone(), request)),
    )
}
fn rejected(status: StatusCode) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .expect("fixed response")
}
async fn upgrade<T: Interconnect + ClientAuthentication + Clone>(
    service: T,
    limiter: RateLimiter,
    mut request: Request<Body>,
) -> Response<Body> {
    let Some(ip) = waymark_http::client_ip(&request) else {
        return rejected(StatusCode::BAD_REQUEST);
    };
    let mut upload = match limiter.request(ip) {
        Ok(u) => u,
        Err(e) => return e.response(),
    };
    let protocol = request
        .headers()
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|v| v.split(',').any(|v| v.trim() == websocket::SUBPROTOCOL));
    if request.uri().query().is_some()
        || !protocol
        || request
            .headers()
            .get(websocket::VERSION_HEADER)
            .and_then(|h| h.to_str().ok())
            != Some("1")
    {
        if let Err(e) = upload.classify(false) {
            return e.response();
        }
        return rejected(StatusCode::BAD_REQUEST);
    }
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Waymark "))
        .filter(|s| !s.is_empty());
    let Some(token) = token else {
        if let Err(e) = upload.classify(false) {
            return e.response();
        }
        return rejected(StatusCode::UNAUTHORIZED);
    };
    let context = match service
        .authenticate_connection(CallContext::with_credential(token))
        .await
    {
        Ok(c) => c,
        Err(e) => {
            if let Err(e) = upload.classify(false) {
                return e.response();
            }
            return rejected(if e.code == waymark_protocol::ErrorCode::Unauthenticated {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            });
        }
    };
    let guard = context.cancellation.clone().drop_guard();
    if let Err(e) = upload.classify(true) {
        return e.response();
    }
    let upgraded = hyper::upgrade::on(&mut request);
    let mut response = match tungstenite::handshake::server::create_response(&request.map(|_| ())) {
        Ok(r) => r.map(|_| Body::empty()),
        Err(_) => return rejected(StatusCode::BAD_REQUEST),
    };
    response.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        http::HeaderValue::from_static(websocket::SUBPROTOCOL),
    );
    response.headers_mut().insert(
        websocket::VERSION_HEADER,
        http::HeaderValue::from_static("1"),
    );
    tokio::spawn(async move {
        let cancel = context.cancellation.clone();
        let _guard = guard;
        let work = async move {
            let io = LimitedIo::new(
                TokioIo::new(upgraded.await.map_err(io::Error::other)?),
                upload,
            );
            let socket = WebSocketStream::from_raw_socket(
                io,
                tungstenite::protocol::Role::Server,
                Some(websocket::config()),
            )
            .await;
            let connection_cancel = context.cancellation.clone();
            let incoming = futures_util::stream::once(async move {
                Ok::<_, io::Error>(
                    websocket::WebSocketIo::new(socket).with_cancellation(connection_cancel),
                )
            })
            .chain(futures_util::stream::pending());
            let server = InterconnectServer::with_interceptor(
                service,
                move |mut request: tonic::Request<()>| {
                    request.extensions_mut().insert(context.clone());
                    Ok(request)
                },
            );
            tonic::transport::Server::builder()
                .add_service(server)
                .serve_with_incoming(incoming)
                .await
                .map_err(io::Error::other)
        };
        tokio::select! {biased;_=cancel.cancelled()=>(),_=work=>()}
    });
    response
}
