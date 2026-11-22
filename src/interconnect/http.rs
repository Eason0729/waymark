//! Authenticated HTTP upgrade and gRPC over the resulting WebSocket.
use crate::interconnect::{core_authentication, websocket};
use crate::protocol::interconnect_server::InterconnectServer;
use crate::protocol::{
    AuthenticatedConnection, CallContext, CoreAuthentication, InstallationAuthentication,
    Interconnect, OperationError,
};
use crate::rate_limit::{RateLimiter, RequestPermit, ScheduledIo, UnclassifiedPermit};
use axum::{Router, body::Body, routing::get};
use http::{Request, Response, StatusCode, header};
use hyper::upgrade::OnUpgrade;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use std::io;
use tokio_tungstenite::{WebSocketStream, tungstenite};
use tower::ServiceExt;
pub fn router<T: Interconnect + InstallationAuthentication + CoreAuthentication + Clone>(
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

/// Validate and authenticate the upgrade request, answer the installation's Core challenge, then
/// serve the Interconnect session in a background task once the WebSocket handshake completes.
async fn upgrade<T: Interconnect + InstallationAuthentication + CoreAuthentication + Clone>(
    service: T,
    limiter: RateLimiter,
    mut request: Request<Body>,
) -> Response<Body> {
    let Some(ip) = crate::rate_limit::client_ip(&request) else {
        return rejected(StatusCode::BAD_REQUEST);
    };
    let permit = match limiter.request(ip) {
        Ok(u) => u,
        Err(e) => return e.response(),
    };
    if !is_interconnect_upgrade(&request) {
        return reject_unauthenticated(permit, StatusCode::BAD_REQUEST);
    }
    let Some(challenge) = core_challenge(&request).map(str::to_owned) else {
        return reject_unauthenticated(permit, StatusCode::BAD_REQUEST);
    };
    let Some(mut response) = switching_protocols(&request) else {
        return reject_unauthenticated(permit, StatusCode::BAD_REQUEST);
    };
    let Some(token) = access_token(&request) else {
        return reject_unauthenticated(permit, StatusCode::UNAUTHORIZED);
    };
    let installation_id = match service.authenticate_connection(token).await {
        Ok(installation_id) => installation_id,
        Err(error) => {
            tracing::info!(reason = %error.reason, "Interconnect connection rejected");
            return reject_unauthenticated(permit, authentication_failure_status(&error));
        }
    };
    let permit = match permit.classify(true) {
        Ok(permit) => permit,
        Err(e) => return e.response(),
    };
    let proof = match service.installation_secret(&installation_id) {
        Ok(secret) => core_authentication::proof(&secret, &challenge),
        Err(error) => {
            tracing::error!(reason = %error.reason, "Core cannot answer the Core challenge");
            return rejected(authentication_failure_status(&error));
        }
    };
    let Ok(proof) = http::HeaderValue::from_str(&proof) else {
        return rejected(StatusCode::INTERNAL_SERVER_ERROR);
    };
    response
        .headers_mut()
        .insert(core_authentication::PROOF_HEADER, proof);
    let token = token.to_owned();
    let upgraded = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        if let Err(error) = serve_session(service, &token, upgraded, permit).await {
            tracing::info!(%error, "Interconnect transport closed");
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
    request.uri().query().is_none() && subprotocol && version == Some(websocket::VERSION)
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
    if error.code == crate::protocol::ErrorCode::Unauthenticated {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

/// Count the request against the unauthenticated request budget, then reject it.
fn reject_unauthenticated(permit: UnclassifiedPermit, status: StatusCode) -> Response<Body> {
    match permit.classify(false) {
        Ok(_) => rejected(status),
        Err(e) => e.response(),
    }
}

/// The `101 Switching Protocols` response that selects the Interconnect subprotocol.
fn switching_protocols(request: &Request<Body>) -> Option<Response<Body>> {
    let mut head = Request::builder()
        .method(request.method())
        .uri(request.uri())
        .version(request.version())
        .body(())
        .ok()?;
    *head.headers_mut() = request.headers().clone();
    let response = tungstenite::handshake::server::create_response(&head).ok()?;
    let mut response = response.map(|_| Body::empty());
    response.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        http::HeaderValue::from_static(websocket::SUBPROTOCOL),
    );
    response.headers_mut().insert(
        websocket::VERSION_HEADER,
        http::HeaderValue::from_static(websocket::VERSION),
    );
    Some(response)
}

/// Serve gRPC for one authenticated Interconnect session over the upgraded WebSocket.
async fn serve_session<T: Interconnect + InstallationAuthentication + Clone>(
    service: T,
    token: &str,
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
    // Recheck revocation under the hub lock after the HTTP upgrade has succeeded.
    let connection = service
        .open_connection(token)
        .await
        .map_err(io::Error::other)?;
    let context = connection.context.clone();
    let cancel = context.cancellation.clone();
    let _guard = cancel.clone().drop_guard();
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(()),
        () = wait_for_expiry(&service, &connection) => Ok(()),
        result = serve_rpc(service.clone(), context, socket) => result,
    };
    cancel.cancel();
    service.end_connection(&connection).await;
    result
}

/// Recheck wall time after host suspend or a clock adjustment.
async fn wait_for_expiry(
    service: &impl InstallationAuthentication,
    connection: &AuthenticatedConnection,
) {
    let Some(expires_at) = connection.expires_at else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        let remaining = expires_at - service.now();
        if remaining <= 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(remaining.min(60) as u64)).await;
    }
}

/// Serve gRPC on the session's single HTTP/2 connection; returns when the connection closes.
async fn serve_rpc<T: Interconnect, S>(
    service: T,
    context: CallContext,
    socket: WebSocketStream<S>,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let io = websocket::WebSocketIo::new(socket).with_cancellation(context.cancellation.clone());
    let service = InterconnectServer::new(service).map_request(
        move |mut request: Request<hyper::body::Incoming>| {
            request.extensions_mut().insert(context.clone());
            request
        },
    );
    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(std::time::Duration::from_secs(10)))
        .keep_alive_timeout(std::time::Duration::from_secs(5))
        .serve_connection(TokioIo::new(io), TowerToHyperService::new(service))
        .await
        .map_err(io::Error::other)
}

#[cfg(test)]
#[path = "tests/http.rs"]
mod tests;
