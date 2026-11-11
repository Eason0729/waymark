//! Dashboard access to registrations; activity and deletion remain Core operations.
use super::{PageQuery, dashboard_token, page};
use crate::{
    Core, DomainRegistration,
    authentication::{AuthError, AuthResult},
};
use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
};
use http::{HeaderMap, StatusCode};
use waymark_protocol::{ErrorCode, OperationError};

fn error(error: OperationError) -> AuthError {
    let status = match error.code {
        ErrorCode::Unauthenticated => 401,
        ErrorCode::PermissionDenied => 403,
        ErrorCode::NotFound => 404,
        ErrorCode::FailedPrecondition => 409,
        _ => 503,
    };
    // OperationError reasons in Core's registration operations are fixed identifiers.
    let code = match error.reason.as_str() {
        "route_unknown" => "route_unknown",
        "route_active" => "route_active",
        "route_recently_online" => "route_recently_online",
        "administrator_required" => "administrator_required",
        _ => "registration_unavailable",
    };
    AuthError::new(status, code)
}

#[utoipa::path(get, path = "/web/domains", operation_id = "list_registrations",
    params(("page_size" = Option<usize>, Query), ("page_token" = Option<String>, Query)),
    responses((status = 200, body = super::Page<DomainRegistration>), (status = "default", body = super::ErrorResponse)))]
pub(super) async fn list(
    State(core): State<Core>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> AuthResult<Json<super::Page<DomainRegistration>>> {
    let user = core.current_user(&dashboard_token(&headers)?).await?;
    let Query(query) = query.map_err(|_| AuthError::new(400, "invalid_query"))?;
    if query.disabled.is_some() || query.user_id.is_some() || query.revoked.is_some() {
        return Err(AuthError::new(400, "invalid_query"));
    }
    page(core.registrations(&user.id).await.map_err(error)?, &query)
}

#[utoipa::path(get, path = "/web/domains/{id}", operation_id = "get_registration", params(("id" = String, Path)),
    responses((status = 200, body = DomainRegistration), (status = "default", body = super::ErrorResponse)))]
pub(super) async fn detail(
    State(core): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<Json<DomainRegistration>> {
    let user = core.current_user(&dashboard_token(&headers)?).await?;
    Ok(Json(core.registration(&user.id, &id).await.map_err(error)?))
}

#[utoipa::path(delete, path = "/web/domains/{id}", operation_id = "delete_registration", params(("id" = String, Path), ("X-Waymark-CSRF" = String, Header)),
    responses((status = 204), (status = "default", body = super::ErrorResponse)))]
pub(super) async fn delete(
    State(core): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<StatusCode> {
    let user = core.current_user(&dashboard_token(&headers)?).await?;
    match core.delete_registration(&user.id, &id).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(error) if error.code == ErrorCode::NotFound => Ok(StatusCode::NO_CONTENT),
        Err(reason) => Err(error(reason)),
    }
}
