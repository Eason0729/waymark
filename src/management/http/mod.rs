//! Management HTTP adapter. Mount the router on the configured management hostname.
//! Mutations require the exact HTTPS Origin and `X-Waymark-CSRF: 1` from the dashboard.
mod assets;
mod authentication;
mod browser;
mod domains;
mod installations;
mod interconnect;
mod oauth;
pub mod openapi;
use crate::management::{
    Core,
    error::{Error, Kind, Result},
};
use ::http::{HeaderMap, StatusCode, header};
pub use assets::{frontend, frontend_from_directory};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State, rejection::JsonRejection},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
/// Errors not meant for users all show as `service_unavailable`; the cause is in the log.
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let code = match self.kind() {
            Kind::Unavailable | Kind::Internal => "service_unavailable",
            _ => self.code(),
        };
        let details = match self {
            Error::PasswordPolicy {
                minimum_length,
                maximum_length,
            } => Some(json!({
                "minimum_length": minimum_length,
                "maximum_length": maximum_length,
                "length_unit": "utf8_bytes",
            })),
            _ => None,
        };
        let error = ErrorResponse {
            error: ErrorDetails {
                code: code.to_owned(),
                message: code.to_owned(),
                details,
            },
        };
        let mut response = (status(self.kind()), Json(error)).into_response();
        if let Error::TotpLimit {
            retry_after_seconds,
        } = self
        {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, retry_after_seconds.into());
        }
        response
    }
}
pub(crate) fn status(kind: Kind) -> StatusCode {
    match kind {
        Kind::InvalidArgument => StatusCode::BAD_REQUEST,
        Kind::Unauthenticated => StatusCode::UNAUTHORIZED,
        Kind::PermissionDenied => StatusCode::FORBIDDEN,
        Kind::NotFound => StatusCode::NOT_FOUND,
        Kind::FailedPrecondition | Kind::AlreadyExists | Kind::Aborted => StatusCode::CONFLICT,
        Kind::Gone => StatusCode::GONE,
        Kind::ResourceExhausted => StatusCode::TOO_MANY_REQUESTS,
        Kind::Unavailable | Kind::Internal => StatusCode::SERVICE_UNAVAILABLE,
    }
}
pub(crate) fn body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T> {
    body.map(|Json(v)| v).map_err(|_| Error::InvalidRequest)
}
/// The value of the named cookie. A repeated cookie or a non-text header is invalid.
pub(crate) fn cookie(headers: &HeaderMap, name: &str) -> Result<Option<String>> {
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
            let value = std::str::from_utf8(&pair[at + 1..]).map_err(|_| Error::CookieInvalid)?;
            values.push(value.to_owned());
        }
    }
    if values.len() > 1 {
        return Err(Error::CookieInvalid);
    }
    Ok(values.pop())
}
use crate::protocol::cookies::{DASHBOARD_COOKIE, SESSION_COOKIE};
/// The dashboard credential. Handlers never accept `waymark_session`, which every proxy sees.
pub(crate) fn dashboard_token(headers: &HeaderMap) -> Result<String> {
    cookie(headers, DASHBOARD_COOKIE)?.ok_or(Error::SessionInvalid)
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
/// A single `Host` header naming `hostname`, on the default HTTPS port.
fn valid_host(headers: &HeaderMap, hostname: &str) -> bool {
    crate::protocol::validation::host_header(headers)
        .ok()
        .flatten()
        .is_some_and(|a| {
            a.host().eq_ignore_ascii_case(hostname) && matches!(a.port_u16(), None | Some(443))
        })
}
async fn guard(State(service): State<Core>, request: Request, next: Next) -> Response {
    let Some(ip) = crate::rate_limit::client_ip(&request) else {
        return Error::PeerAddressMissing.into_response();
    };
    if request.method() == ::http::Method::POST
        && matches!(
            request.uri().path(),
            "/web/session" | "/web/session/challenge"
        )
        && let Err(e) = service.0.sso_limiter.request(ip)
    {
        return e.response().into_response();
    }
    let allowed_host = &service.0.config.hostname;
    let valid_host = valid_host(request.headers(), allowed_host);
    let trusted_origin = format!("https://{allowed_host}");
    let result = if !valid_host {
        Error::HostInvalid.into_response()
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
        Error::CsrfInvalid.into_response()
    } else {
        next.run(request).await
    };
    let mut result = result;
    result.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    result.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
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
    let Some(ip) = crate::rate_limit::client_ip(&request) else {
        return Error::PeerAddressMissing.into_response();
    };
    let permit = match service.0.limiter.request(ip) {
        Ok(permit) => permit,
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
    let traffic = if authenticated {
        crate::rate_limit::Traffic::Authenticated
    } else {
        crate::rate_limit::Traffic::Unauthenticated
    };
    let permit = match permit.classify(traffic) {
        Ok(permit) => permit,
        Err(e) => return e.response().into_response(),
    };
    let result = next
        .run(request.map(|body| permit.request_body(body)))
        .await;
    result.map(|body| permit.response_body(body))
}
/// Dashboard, installation and Interconnect HTTP APIs. Configure authentication before serving
/// requests.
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
        .merge(interconnect::router(service.clone()))
        .merge(oauth::router(service))
}
#[derive(serde::Deserialize)]
pub(super) struct DeleteQuery {
    #[serde(default)]
    force: bool,
}
/// Combine API routes with a frontend router that handles file lookup and page fallback.
/// Unknown API paths remain 404 responses, independently of the frontend's fallback.
fn frontend_with_fallback(service: Core, api: Router, pages: Router) -> Router {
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
            "/.well-known",
            axum::routing::any(|| async { StatusCode::NOT_FOUND }),
        )
        .route(
            "/.well-known/{*path}",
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
