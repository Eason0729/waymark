//! Dashboard access to routes; activity and deletion remain Core operations.
use super::{DeleteQuery, dashboard_token};
use crate::management::{
    Core, Kind, RouteDetails,
    error::{Error, Result},
};
use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
};
use http::{HeaderMap, StatusCode};

#[utoipa::path(get, path = "/web/domains", operation_id = "list_registrations",
    responses((status = 200, body = Vec<RouteDetails>), (status = "default", body = super::ErrorResponse)))]
pub(super) async fn list(
    State(core): State<Core>,
    headers: HeaderMap,
) -> Result<Json<Vec<RouteDetails>>> {
    let user = core.current_user(&dashboard_token(&headers)?).await?;
    Ok(Json(core.routes(&user.id).await?))
}

#[utoipa::path(get, path = "/web/domains/{id}", operation_id = "get_registration", params(("id" = String, Path)),
    responses((status = 200, body = RouteDetails), (status = "default", body = super::ErrorResponse)))]
pub(super) async fn detail(
    State(core): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RouteDetails>> {
    let user = core.current_user(&dashboard_token(&headers)?).await?;
    Ok(Json(core.route(&user.id, &id).await?))
}

#[utoipa::path(delete, path = "/web/domains/{id}", operation_id = "delete_registration", params(("id" = String, Path), ("force" = Option<bool>, Query), ("X-Waymark-CSRF" = String, Header)),
    responses((status = 204), (status = "default", body = super::ErrorResponse)))]
pub(super) async fn delete(
    State(core): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<DeleteQuery>, QueryRejection>,
) -> Result<StatusCode> {
    let user = core.current_user(&dashboard_token(&headers)?).await?;
    let Query(query) = query.map_err(|_| Error::InvalidQuery)?;
    match core.delete_route(&user.id, &id, query.force).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(error) if error.kind() == Kind::NotFound => Ok(StatusCode::NO_CONTENT),
        Err(error) => Err(error),
    }
}
