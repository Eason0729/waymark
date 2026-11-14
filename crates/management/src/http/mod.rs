//! Management HTTP adapter. Mount the router on the configured management hostname.
//! Mutations require the exact HTTPS Origin and `X-Waymark-CSRF: 1` from the dashboard.
mod assets;
mod authentication;
mod browser;
mod domains;
mod installations;
mod oauth;
pub mod openapi;
use crate::{
    Core,
    authentication::{AuthError, AuthResult},
};
use ::http::{HeaderMap, StatusCode, header};
pub use assets::frontend_from_directory;
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Request, State, rejection::JsonRejection},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::Value;
impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let error = ErrorResponse {
            error: ErrorDetails {
                code: self.code.to_owned(),
                message: self.code.to_owned(),
                details: self.details,
            },
        };
        (
            StatusCode::from_u16(self.status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
            Json(error),
        )
            .into_response()
    }
}
/// The dashboard error for a refused Core operation. Only `reasons`, which are fixed
/// identifiers, pass through; any other reason becomes `fallback`.
fn operation_error(
    error: waymark_protocol::OperationError,
    reasons: &[&'static str],
    fallback: &'static str,
) -> AuthError {
    use waymark_protocol::ErrorCode;
    let status = match error.code {
        ErrorCode::Unauthenticated => 401,
        ErrorCode::PermissionDenied => 403,
        ErrorCode::NotFound => 404,
        ErrorCode::FailedPrecondition => 409,
        _ => 503,
    };
    let code = reasons
        .iter()
        .find(|reason| **reason == error.reason)
        .copied()
        .unwrap_or(fallback);
    AuthError::new(status, code)
}
pub(crate) fn body<T>(body: Result<Json<T>, JsonRejection>) -> AuthResult<T> {
    body.map(|Json(v)| v)
        .map_err(|_| AuthError::new(400, "invalid_request"))
}
/// The value of the named cookie. A repeated cookie or a non-text header is invalid.
pub(crate) fn cookie(headers: &HeaderMap, name: &str) -> AuthResult<Option<String>> {
    let invalid = || AuthError::new(400, "cookie_invalid");
    let mut values = Vec::new();
    // Cookies of applications under the zone also arrive here; their bytes need not be ASCII.
    let pairs = headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|header| header.as_bytes().split(|b| *b == b';'))
        .map(<[u8]>::trim_ascii);
    for pair in pairs {
        let Some(at) = pair.iter().position(|b| *b == b'=') else {
            continue;
        };
        if pair[..at].trim_ascii() == name.as_bytes() {
            let value = std::str::from_utf8(&pair[at + 1..]).map_err(|_| invalid())?;
            values.push(value.to_owned());
        }
    }
    if values.len() > 1 {
        return Err(invalid());
    }
    Ok(values.pop())
}
pub(crate) const SESSION_COOKIE: &str = "waymark_session";
pub(crate) const DASHBOARD_COOKIE: &str = "waymark_dashboard";
/// The dashboard credential. Handlers never accept `waymark_session`, which every proxy sees.
pub(crate) fn dashboard_token(headers: &HeaderMap) -> AuthResult<String> {
    cookie(headers, DASHBOARD_COOKIE)?.ok_or_else(|| AuthError::new(401, "session_invalid"))
}
pub(crate) fn set_cookie(
    response: &mut Response,
    name: &str,
    value: &str,
    path: &str,
    max_age: u64,
    domain: Option<&str>,
) {
    let domain = domain.map(|d| format!("; Domain={d}")).unwrap_or_default();
    let value = format!(
        "{name}={value}; Path={path}; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax{domain}"
    );
    response.headers_mut().append(
        header::SET_COOKIE,
        value.parse().expect("generated opaque cookie"),
    );
}
fn valid_host(headers: &HeaderMap, hostname: &str) -> bool {
    let hosts: Vec<_> = headers.get_all(header::HOST).iter().collect();
    let authority = hosts
        .first()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<::http::uri::Authority>().ok());
    hosts.len() == 1
        && authority.is_some_and(|a| {
            a.host() == hostname && (a.port_u16().is_none() || a.port_u16() == Some(443))
        })
}
async fn guard(State(service): State<Core>, request: Request, next: Next) -> Response {
    let Some(ip) = waymark_http::client_ip(&request) else {
        return AuthError::new(400, "peer_address_missing").into_response();
    };
    if request.method() == ::http::Method::POST
        && matches!(
            request.uri().path(),
            "/web/session" | "/web/session/challenge"
        )
        && let Err(e) = service.0.limiter.sso(ip)
    {
        return e.response().into_response();
    }
    let allowed_host = &service.0.config.hostname;
    let valid_host = valid_host(request.headers(), allowed_host);
    let trusted_origin = format!("https://{allowed_host}");
    let result = if !valid_host {
        AuthError::new(400, "host_invalid").into_response()
    } else if request.method() != ::http::Method::GET
        && request.method() != ::http::Method::HEAD
        && (request.headers().get_all(header::ORIGIN).iter().count() != 1
            || request.headers().get_all("x-waymark-csrf").iter().count() != 1
            || request
                .headers()
                .get(header::ORIGIN)
                .and_then(|h| h.to_str().ok())
                != Some(&trusted_origin)
            || request
                .headers()
                .get("x-waymark-csrf")
                .and_then(|h| h.to_str().ok())
                != Some("1"))
    {
        AuthError::new(403, "csrf_invalid").into_response()
    } else {
        next.run(request).await
    };
    let mut result = result;
    result
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().expect("header"));
    result.headers_mut().insert(
        header::REFERRER_POLICY,
        "no-referrer".parse().expect("header"),
    );
    result
}
async fn limits(State(service): State<Core>, request: Request, next: Next) -> Response {
    limited(&service, request, next, true).await
}
pub(super) async fn limited(
    service: &Core,
    request: Request,
    next: Next,
    dashboard_session: bool,
) -> Response {
    let Some(ip) = waymark_http::client_ip(&request) else {
        return AuthError::new(400, "peer_address_missing").into_response();
    };
    let mut permit = match service.0.limiter.request(ip) {
        Ok(u) => u,
        Err(e) => return e.response().into_response(),
    };
    let authenticated = if dashboard_session {
        match dashboard_token(request.headers()) {
            Ok(token) => service.current_user(&token).await.is_ok(),
            Err(_) => false,
        }
    } else {
        false
    };
    if let Err(e) = permit.classify(authenticated) {
        return e.response().into_response();
    }
    let result = next
        .run(request.map(|body| permit.request_body(body)))
        .await;
    result.map(|body| permit.response_body(body))
}
/// Dashboard and Interconnect installation HTTP APIs. Configure authentication before serving requests.
pub fn router(service: Core) -> Router {
    let dashboard = Router::new()
        .route(
            "/web/session",
            post(authentication::sign_in).delete(browser::logout),
        )
        .route("/web/session/challenge", post(authentication::challenge))
        .route("/web/me", get(browser::me))
        .route("/web/me/security", get(authentication::security))
        .route("/web/me/password", post(authentication::password))
        .route("/web/me/totp/enroll", post(authentication::enroll))
        .route(
            "/web/me/totp/{enrollment_id}/confirm",
            post(authentication::confirm),
        )
        .route(
            "/web/me/totp/{enrollment_id}",
            axum::routing::delete(authentication::cancel),
        )
        .route("/web/me/totp/disable", post(authentication::disable))
        .route("/web/me/recovery-codes", post(authentication::replace))
        .route(
            "/web/users",
            get(authentication::users).post(authentication::create),
        )
        .route(
            "/web/users/{user_id}",
            get(authentication::get_user)
                .patch(authentication::status)
                .delete(authentication::delete),
        )
        .route(
            "/web/users/{user_id}/password",
            post(authentication::reset_password),
        )
        .route(
            "/web/users/{user_id}/mfa/reset",
            post(authentication::reset_mfa),
        )
        .route("/web/installations", get(installations::list))
        .route("/web/domains", get(domains::list))
        .route(
            "/web/domains/{id}",
            get(domains::detail).delete(domains::delete),
        )
        .route(
            "/web/installations/{id}",
            get(installations::detail).delete(installations::delete),
        )
        .route(
            "/web/installations/{id}/decision",
            post(installations::decision),
        )
        .route("/web/sessions", get(browser::sessions))
        .route(
            "/web/sessions/{session_id}",
            axum::routing::delete(browser::revoke),
        )
        .merge(oauth::dashboard_router())
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn_with_state(service.clone(), guard))
        .layer(middleware::from_fn_with_state(service.clone(), limits))
        .with_state(service.clone());
    dashboard
        .merge(installations::router(service.clone()))
        .merge(oauth::router(service))
}
/// Parse an account command body. Explicit `null` values are rejected, including inside
/// `proof`, so an omitted field and a null field are never confused.
pub(crate) fn account_command_body<T: serde::de::DeserializeOwned>(
    input: Result<Json<Value>, JsonRejection>,
) -> AuthResult<T> {
    let invalid = || AuthError::new(400, "invalid_request");
    let value = body(input)?;
    let object = value.as_object().ok_or_else(invalid)?;
    let proof_has_null = object.get("proof").is_some_and(|proof| {
        proof
            .as_object()
            .is_none_or(|o| o.values().any(Value::is_null))
    });
    if object.values().any(Value::is_null) || proof_has_null {
        return Err(invalid());
    }
    serde_json::from_value(value).map_err(|_| invalid())
}
#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct PageQuery {
    pub page_size: Option<usize>,
    pub page_token: Option<String>,
    pub disabled: Option<bool>,
    pub user_id: Option<String>,
    pub revoked: Option<bool>,
    pub client_id: Option<String>,
}
pub(crate) fn page<T: serde::Serialize>(
    items: Vec<T>,
    query: &PageQuery,
) -> AuthResult<Json<Page<T>>> {
    let size = query.page_size.unwrap_or(50);
    if !(1..=200).contains(&size) {
        return Err(AuthError::new(400, "page_size_invalid"));
    }
    let offset = match &query.page_token {
        None => 0,
        Some(t) => {
            let b = data_encoding::BASE64URL_NOPAD
                .decode(t.as_bytes())
                .map_err(|_| AuthError::new(400, "page_token_invalid"))?;
            std::str::from_utf8(&b)
                .ok()
                .and_then(|s| s.strip_prefix("offset:"))
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(|| AuthError::new(400, "page_token_invalid"))?
        }
    };
    let has_next = offset.saturating_add(size) < items.len();
    let items: Vec<_> = items.into_iter().skip(offset).take(size).collect();
    Ok(Json(Page {
        items,
        next_page_token: has_next.then(|| {
            data_encoding::BASE64URL_NOPAD.encode(format!("offset:{}", offset + size).as_bytes())
        }),
    }))
}

/// Combine explicit asset/API routes with the static frontend's page fallback.
pub fn frontend(
    service: Core,
    api: Router,
    assets: Router,
    index: impl Into<axum::body::Bytes>,
) -> Router {
    let index = index.into();
    let pages = assets.fallback(move |request: Request| {
        let index = index.clone();
        async move {
            match *request.method() {
                ::http::Method::GET | ::http::Method::HEAD => Response::builder()
                    .header(::http::header::CONTENT_TYPE, "text/html; charset=utf-8")
                    .header(::http::header::CONTENT_LENGTH, index.len())
                    .header(
                        ::http::header::CONTENT_SECURITY_POLICY,
                        "frame-ancestors 'none'",
                    )
                    .header(::http::header::X_FRAME_OPTIONS, "DENY")
                    .header(::http::header::REFERRER_POLICY, "no-referrer")
                    .body(if request.method() == ::http::Method::HEAD {
                        Body::empty()
                    } else {
                        Body::from(index)
                    })
                    .expect("fixed response")
                    .into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    });
    frontend_with_fallback(service, api, pages)
}

/// Combine API routes with a frontend router that already handles file lookup and page fallback.
/// Unknown API paths remain 404 responses, independently of the frontend's fallback.
pub fn frontend_with_fallback(service: Core, api: Router, pages: Router) -> Router {
    let pages = pages
        .route(
            "/web",
            axum::routing::any(|| async { StatusCode::NOT_FOUND }),
        )
        .route(
            "/web/{*path}",
            axum::routing::any(|| async { StatusCode::NOT_FOUND }),
        )
        .route(
            "/oauth",
            axum::routing::any(|| async { StatusCode::NOT_FOUND }),
        )
        .route(
            "/oauth/{*path}",
            axum::routing::any(|| async { StatusCode::NOT_FOUND }),
        )
        .route(
            "/interconnect/{*path}",
            axum::routing::any(|| async { StatusCode::NOT_FOUND }),
        )
        .layer(middleware::from_fn_with_state(service, limits));
    api.merge(pages)
}

#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_page_token: Option<String>,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct ErrorResponse {
    pub error: ErrorDetails,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct ErrorDetails {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}
