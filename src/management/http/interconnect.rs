//! `GET /interconnect`: authenticate the upgrade, answer the installation's Core challenge, then
//! serve gRPC over the WebSocket until the connection closes, its access token expires, or Core
//! closes it.
use crate::interconnect::{core_authentication, websocket};
use crate::management::{
    AuthenticatedConnection, Core, Kind, application::authentication::now, error::Error,
};
use crate::protocol::interconnect_server::InterconnectServer;
use crate::protocol::{CallContext, Interconnect};
use crate::rate_limit::{RequestPermit, ScheduledIo, UnclassifiedPermit};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    routing::get,
};
use http::{Response, StatusCode, header};
use hyper::upgrade::OnUpgrade;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use std::io;
use tokio_tungstenite::{WebSocketStream, tungstenite};
use tower::ServiceExt;

pub(super) fn router(core: Core) -> Router {
    Router::new()
        .route(websocket::PATH, get(upgrade))
        .with_state(core)
}

fn rejected(status: StatusCode) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .expect("fixed response")
}

/// Validate the upgrade request and open the installation's connection, answer its Core
/// challenge, then serve the connection in a background task once the WebSocket handshake
/// completes.
async fn upgrade(State(core): State<Core>, mut request: Request) -> Response<Body> {
    let Some(ip) = crate::rate_limit::client_ip(&request) else {
        return rejected(StatusCode::BAD_REQUEST);
    };
    let permit = match core.0.limiter.request(ip) {
        Ok(permit) => permit,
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
    let connection = match core.open_connection(token).await {
        Ok(connection) => connection,
        Err(error) => {
            tracing::info!(reason = %error, "Interconnect connection rejected");
            return reject_unauthenticated(permit, authentication_failure_status(error));
        }
    };
    let permit = match permit.classify(true) {
        Ok(permit) => permit,
        Err(e) => {
            core.end_connection(&connection).await;
            return e.response();
        }
    };
    let secret = match core.installation_secret(&connection.installation_id) {
        Ok(secret) => secret,
        Err(error) => {
            tracing::error!(reason = %error, "Core cannot answer the Core challenge");
            core.end_connection(&connection).await;
            return rejected(authentication_failure_status(error));
        }
    };
    let proof = core_authentication::proof(&secret, &challenge);
    response.headers_mut().insert(
        core_authentication::PROOF_HEADER,
        http::HeaderValue::from_str(&proof).expect("Base64URL header value"),
    );
    let upgraded = hyper::upgrade::on(&mut request);
    tokio::spawn(serve_connection(core, connection, upgraded, permit));
    response
}

/// Accept only the Interconnect subprotocol and version, without a query string.
fn is_interconnect_upgrade(request: &Request) -> bool {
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
fn core_challenge(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(core_authentication::CHALLENGE_HEADER)
        .and_then(|h| h.to_str().ok())
        .filter(|challenge| core_authentication::is_challenge(challenge))
}

/// The installation access token from `Authorization: Waymark <token>`.
fn access_token(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Waymark "))
        .filter(|s| !s.is_empty())
}

fn authentication_failure_status(error: Error) -> StatusCode {
    if error.kind() == Kind::Unauthenticated {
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
fn switching_protocols(request: &Request) -> Option<Response<Body>> {
    let mut head = http::Request::builder()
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

/// Serve the connection until it closes, its access token expires, or Core closes it; then
/// remove it from the hub.
async fn serve_connection(
    core: Core,
    connection: AuthenticatedConnection,
    upgraded: OnUpgrade,
    permit: RequestPermit,
) {
    let cancel = connection.context.cancellation.clone();
    let _guard = cancel.clone().drop_guard();
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(()),
        () = wait_for_expiry(&core, connection.expires_at) => Ok(()),
        result = serve_upgraded(core.clone(), connection.context.clone(), upgraded, permit) => result,
    };
    cancel.cancel();
    core.end_connection(&connection).await;
    if let Err(error) = result {
        tracing::info!(%error, "Interconnect transport closed");
    }
}

/// Recheck wall time after host suspend or a clock adjustment.
async fn wait_for_expiry(core: &Core, expires_at: Option<i64>) {
    let Some(expires_at) = expires_at else {
        return std::future::pending().await;
    };
    loop {
        let remaining = expires_at - now(core);
        if remaining <= 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(remaining.min(60) as u64)).await;
    }
}

async fn serve_upgraded(
    core: Core,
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
    serve_rpc(core, context, socket).await
}

/// Serve gRPC on the connection's single HTTP/2 connection; returns when the connection closes.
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
        move |mut request: http::Request<hyper::body::Incoming>| {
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
#[path = "tests/interconnect.rs"]
mod tests;
