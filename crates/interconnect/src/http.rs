//! Authenticated HTTP upgrade and gRPC over the resulting WebSocket.
use crate::{core_authentication, websocket};
use axum::{Router, body::Body, routing::get};
use futures_util::StreamExt;
use http::{Request, Response, StatusCode, header};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use std::io;
use tokio_tungstenite::{WebSocketStream, tungstenite};
use waymark_http::{RateLimiter, RequestPermit, ScheduledIo};
use waymark_protocol::interconnect_server::InterconnectServer;
use waymark_protocol::{
    CallContext, ClientAuthentication, CoreAuthentication, Interconnect, OperationError,
};
pub fn router<T: Interconnect + ClientAuthentication + CoreAuthentication + Clone>(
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

/// Validate and authenticate the upgrade request, answer the client's Core challenge, then
/// serve the Interconnect session in a background task once the WebSocket handshake completes.
async fn upgrade<T: Interconnect + ClientAuthentication + CoreAuthentication + Clone>(
    service: T,
    limiter: RateLimiter,
    mut request: Request<Body>,
) -> Response<Body> {
    let Some(ip) = waymark_http::client_ip(&request) else {
        return rejected(StatusCode::BAD_REQUEST);
    };
    let mut permit = match limiter.request(ip) {
        Ok(u) => u,
        Err(e) => return e.response(),
    };
    if !is_interconnect_upgrade(&request) {
        return reject_unauthenticated(permit, StatusCode::BAD_REQUEST);
    }
    let Some(challenge) = core_challenge(&request).map(str::to_owned) else {
        return reject_unauthenticated(permit, StatusCode::BAD_REQUEST);
    };
    let Some(token) = access_token(&request) else {
        return reject_unauthenticated(permit, StatusCode::UNAUTHORIZED);
    };
    let connection = match service
        .authenticate_connection(CallContext::with_access_token(token))
        .await
    {
        Ok(connection) => connection,
        Err(error) => {
            tracing::info!(reason = %error.reason, "Interconnect connection rejected");
            return reject_unauthenticated(permit, authentication_failure_status(&error));
        }
    };
    let context = connection.context;
    let guard = context.cancellation.clone().drop_guard();
    let proof = match service.installation_secret(&connection.client_id) {
        Ok(secret) => core_authentication::proof(&secret, &challenge),
        Err(error) => {
            tracing::error!(reason = %error.reason, "Core cannot answer the Core challenge");
            return reject_unauthenticated(permit, authentication_failure_status(&error));
        }
    };
    if let Err(e) = permit.classify(true) {
        return e.response();
    }
    let upgraded = hyper::upgrade::on(&mut request);
    let Some(response) = switching_protocols(request, &proof) else {
        return rejected(StatusCode::BAD_REQUEST);
    };
    tokio::spawn(async move {
        let cancel = context.cancellation.clone();
        let _guard = guard;
        let session = serve_session(service, context, upgraded, permit);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => (),
            result = session => {
                if let Err(error) = result {
                    tracing::info!(%error, "Interconnect transport closed");
                }
            }
        }
    });
    response
}

/// Accept only the Interconnect subprotocol and version, without a query string.
fn is_interconnect_upgrade(request: &Request<Body>) -> bool {
    let headers = request.headers();
    let subprotocol = headers
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|v| v.split(',').any(|v| v.trim() == websocket::SUBPROTOCOL));
    let version = headers
        .get(websocket::VERSION_HEADER)
        .and_then(|h| h.to_str().ok());
    request.uri().query().is_none() && subprotocol && version == Some("1")
}

/// The well-formed Core challenge the client sent.
fn core_challenge(request: &Request<Body>) -> Option<&str> {
    request
        .headers()
        .get(core_authentication::CHALLENGE_HEADER)
        .and_then(|h| h.to_str().ok())
        .filter(|challenge| core_authentication::is_challenge(challenge))
}

/// The installation access token from `Authorization: Waymark <token>`.
fn access_token(request: &Request<Body>) -> Option<&str> {
    request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Waymark "))
        .filter(|s| !s.is_empty())
}

fn authentication_failure_status(error: &OperationError) -> StatusCode {
    if error.code == waymark_protocol::ErrorCode::Unauthenticated {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

/// Count the request against the unauthenticated request budget, then reject it.
fn reject_unauthenticated(mut permit: RequestPermit, status: StatusCode) -> Response<Body> {
    if let Err(e) = permit.classify(false) {
        return e.response();
    }
    rejected(status)
}

/// The `101 Switching Protocols` response that selects the Interconnect subprotocol and
/// carries Core's proof.
fn switching_protocols(request: Request<Body>, proof: &str) -> Option<Response<Body>> {
    let response = tungstenite::handshake::server::create_response(&request.map(|_| ())).ok()?;
    let mut response = response.map(|_| Body::empty());
    response.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        http::HeaderValue::from_static(websocket::SUBPROTOCOL),
    );
    response.headers_mut().insert(
        websocket::VERSION_HEADER,
        http::HeaderValue::from_static("1"),
    );
    response.headers_mut().insert(
        core_authentication::PROOF_HEADER,
        http::HeaderValue::from_str(proof).ok()?,
    );
    Some(response)
}

/// Serve gRPC for one authenticated Interconnect session over the upgraded WebSocket.
async fn serve_session<T: Interconnect>(
    service: T,
    context: CallContext,
    upgraded: OnUpgrade,
    permit: RequestPermit,
) -> io::Result<()> {
    let io = ScheduledIo::new(
        TokioIo::new(upgraded.await.map_err(io::Error::other)?),
        permit,
    );
    let socket = WebSocketStream::from_raw_socket(
        io,
        tungstenite::protocol::Role::Server,
        Some(websocket::config()),
    )
    .await;
    let connection_cancel = context.cancellation.clone();
    let incoming = futures_util::stream::once(async move {
        Ok::<_, io::Error>(websocket::WebSocketIo::new(socket).with_cancellation(connection_cancel))
    })
    .chain(futures_util::stream::pending());
    let server =
        InterconnectServer::with_interceptor(service, move |mut request: tonic::Request<()>| {
            request.extensions_mut().insert(context.clone());
            Ok(request)
        });
    tonic::transport::Server::builder()
        .add_service(server)
        .serve_with_incoming(incoming)
        .await
        .map_err(io::Error::other)
}
