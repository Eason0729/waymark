//! OAuth endpoints for public clients: registration, discovery and token requests bound by PKCE,
//! not dashboard cookies or CSRF headers.
use super::super::{limited, valid_host};
use crate::management::{
    Core,
    error::{Error, Result},
    oauth::{OAuthClientRegistration, OAuthTokenRequest, OAuthTokenResponse, register_client},
};
use axum::{
    Form, Json, Router,
    extract::{
        DefaultBodyLimit, Request, State,
        rejection::{FormRejection, JsonRejection},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use http::{HeaderMap, Method, StatusCode, header};
use serde_json::json;

pub(in crate::management::http) fn router(core: Core) -> Router {
    Router::new()
        .route("/oauth/authorize", get(super::authorize))
        .route(
            "/oauth/token",
            post(exchange).options(|| async { StatusCode::NO_CONTENT }),
        )
        .route(
            "/oauth/register",
            post(register).options(|| async { StatusCode::NO_CONTENT }),
        )
        .route("/.well-known/oauth-authorization-server", get(discovery))
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn_with_state(core.clone(), guard))
        .layer(middleware::from_fn_with_state(core.clone(), limits))
        .with_state(core)
}
async fn limits(State(core): State<Core>, request: Request, next: Next) -> Response {
    limited(&core, request, next, false).await
}
async fn guard(State(core): State<Core>, request: Request, next: Next) -> Response {
    // `limits` already refused a request without a peer address. A token request opens an
    // authentication transaction before it can tell an unknown code apart.
    let path = request.uri().path();
    let signs_in =
        path == "/oauth/authorize" || path == "/oauth/token" && request.method() == Method::POST;
    let budget = match crate::rate_limit::client_ip(&request) {
        Some(ip) if signs_in => core.0.sso_limiter.request(ip),
        _ => Ok(()),
    };
    let mut response = if let Err(e) = budget {
        e.response().into_response()
    } else if valid_host(request.headers(), &core.0.config.hostname) {
        next.run(request).await
    } else {
        oauth_error(Error::InvalidRequest)
    };
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::PRAGMA, "no-cache"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS"),
        (header::ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type"),
    ] {
        response
            .headers_mut()
            .insert(name, value.parse().expect("header"));
    }
    response
}
async fn exchange(
    State(core): State<Core>,
    headers: HeaderMap,
    input: Result<Form<OAuthTokenRequest>, FormRejection>,
) -> Response {
    match exchange_request(&core, headers, input).await {
        Ok(token) => Json(token).into_response(),
        Err(error) => oauth_error(error),
    }
}
async fn exchange_request(
    core: &Core,
    headers: HeaderMap,
    input: Result<Form<OAuthTokenRequest>, FormRejection>,
) -> Result<OAuthTokenResponse> {
    let Form(request) = input.map_err(|_| Error::InvalidRequest)?;
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(Error::InvalidClient);
    }
    core.exchange_oauth_code(&request).await
}
async fn register(input: Result<Json<OAuthClientRegistration>, JsonRejection>) -> Response {
    let Ok(Json(registration)) = input else {
        return oauth_error(Error::InvalidClientMetadata);
    };
    match register_client(registration) {
        Ok(metadata) => (StatusCode::CREATED, Json(metadata)).into_response(),
        Err(error) => oauth_error(error),
    }
}
fn oauth_error(error: Error) -> Response {
    let code = match error {
        Error::InvalidClient
        | Error::InvalidGrant
        | Error::UnsupportedGrantType
        | Error::InvalidTarget
        | Error::InvalidRequest
        | Error::InvalidRedirectUri
        | Error::InvalidClientMetadata
        | Error::TemporarilyUnavailable => error.code(),
        _ => "temporarily_unavailable",
    };
    (
        super::super::status(error.kind()),
        Json(json!({"error":code})),
    )
        .into_response()
}
async fn discovery(State(core): State<Core>) -> Json<serde_json::Value> {
    let issuer = format!("https://{}", core.0.config.hostname);
    Json(json!({
        "issuer": issuer, "authorization_endpoint":format!("{issuer}/oauth/authorize"), "token_endpoint":format!("{issuer}/oauth/token"),
        "registration_endpoint":format!("{issuer}/oauth/register"),
        "response_types_supported":["code"], "grant_types_supported":["authorization_code"], "scopes_supported":["mcp"],
        "token_endpoint_auth_methods_supported":["none"],
        "code_challenge_methods_supported":["S256"], "client_id_metadata_document_supported":true,
        "authorization_response_iss_parameter_supported":true,
    }))
}
