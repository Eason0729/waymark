use super::{PageQuery, body, dashboard_token, limited, operation_error, page, valid_host};
use crate::{
    Core,
    authentication::{AuthError, AuthResult, InstallationDetails},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, Path, Query, Request, State,
        rejection::{BytesRejection, JsonRejection, QueryRejection},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use http::{HeaderMap, StatusCode, header};
use serde::Deserialize;
use serde_json::Value;
use waymark_protocol::ErrorCode;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    installation_token: String,
}
#[derive(Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Refresh {
    refresh_token: String,
    request_id: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    approve: bool,
    name: Option<String>,
}

async fn guard(State(core): State<Core>, request: Request, next: Next) -> Response {
    // `limits` already refused a request without a peer address.
    let budget = match waymark_http::client_ip(&request) {
        Some(ip) if request.uri().path() == "/interconnect/install" => core.0.limiter.sso(ip),
        _ => Ok(()),
    };
    let mut response = if let Err(e) = budget {
        e.response().into_response()
    } else if valid_host(request.headers(), &core.0.config.hostname) {
        next.run(request).await
    } else {
        AuthError::new(400, "host_invalid").into_response()
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().expect("header"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        "no-referrer".parse().expect("header"),
    );
    response
}
async fn limits(State(core): State<Core>, request: Request, next: Next) -> Response {
    limited(&core, request, next, false).await
}
pub(super) fn router(core: Core) -> Router {
    Router::new()
        .route("/interconnect/install", post(install))
        .route("/interconnect/confirm", post(confirm))
        .route("/interconnect/refresh", post(refresh))
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn_with_state(core.clone(), guard))
        .layer(middleware::from_fn_with_state(core.clone(), limits))
        .with_state(core)
}
async fn install(
    State(core): State<Core>,
    input: Result<Bytes, BytesRejection>,
) -> AuthResult<Response> {
    let input = input.map_err(|_| AuthError::new(400, "invalid_request"))?;
    if !input.is_empty() {
        return Err(AuthError::new(400, "invalid_request"));
    }
    Ok((StatusCode::CREATED, Json(core.install().await?)).into_response())
}
async fn confirm(
    State(core): State<Core>,
    input: Result<Json<Confirmation>, JsonRejection>,
) -> AuthResult<Response> {
    let input = body(input)?;
    if input.installation_token.is_empty() {
        return Err(AuthError::new(400, "invalid_request"));
    }
    Ok(
        match core.confirm_installation(&input.installation_token).await? {
            None => StatusCode::ACCEPTED.into_response(),
            Some(value) => Json(value).into_response(),
        },
    )
}
#[utoipa::path(
    post,
    path = "/web/installations/{id}/decision",
    params(("id" = String, Path), ("X-Waymark-CSRF" = String, Header)),
    request_body = Decision,
    responses((status = 204), (status = "default", body = super::ErrorResponse)),
)]
pub(super) async fn decision(
    State(core): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<Decision>, JsonRejection>,
) -> AuthResult<StatusCode> {
    let input = body(input)?;
    core.decide_installation(
        &dashboard_token(&headers)?,
        &id,
        input.approve,
        input.name.as_deref(),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
#[utoipa::path(
    get,
    path = "/web/installations",
    params(("page_size" = Option<usize>, Query), ("page_token" = Option<String>, Query)),
    responses((status = 200, body = super::Page<InstallationDetails>), (status = "default", body = super::ErrorResponse)),
)]
pub(super) async fn list(
    State(core): State<Core>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> AuthResult<Json<super::Page<InstallationDetails>>> {
    let Query(query) = query.map_err(|_| AuthError::new(400, "invalid_query"))?;
    if query.disabled.is_some()
        || query.user_id.is_some()
        || query.revoked.is_some()
        || query.client_id.is_some()
    {
        return Err(AuthError::new(400, "invalid_query"));
    }
    page(
        core.list_installations(&dashboard_token(&headers)?).await?,
        &query,
    )
}
#[utoipa::path(
    get,
    path = "/web/installations/{id}",
    params(("id" = String, Path)),
    responses((status = 200, body = InstallationDetails), (status = "default", body = super::ErrorResponse)),
)]
pub(super) async fn detail(
    State(core): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<Json<InstallationDetails>> {
    Ok(Json(
        core.installation(&dashboard_token(&headers)?, &id).await?,
    ))
}

#[utoipa::path(
    delete,
    path = "/web/installations/{id}",
    operation_id = "delete_installation",
    params(("id" = String, Path), ("X-Waymark-CSRF" = String, Header)),
    responses((status = 204), (status = "default", body = super::ErrorResponse)),
)]
pub(super) async fn delete(
    State(core): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<StatusCode> {
    let user = core.current_user(&dashboard_token(&headers)?).await?;
    let reasons = [
        "installation_not_installed",
        "installation_used_by_core",
        "installation_connected",
        "installation_recently_connected",
        "installation_has_routes",
        "administrator_required",
    ];
    match core.delete_installation(&user.id, &id).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(error) if error.code == ErrorCode::NotFound => Ok(StatusCode::NO_CONTENT),
        Err(error) => Err(operation_error(error, &reasons, "installation_unavailable")),
    }
}

async fn refresh(
    State(core): State<Core>,
    input: Result<Json<Refresh>, JsonRejection>,
) -> AuthResult<Json<Value>> {
    let input = body(input)?;
    Ok(Json(
        core.refresh_installation(&input.refresh_token, &input.request_id)
            .await?,
    ))
}
