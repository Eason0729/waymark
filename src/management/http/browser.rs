//! Central session inventory, revocation and logout adapters.
use super::{cookie, dashboard_token, set_cookie};
use crate::management::{Core, Kind, authentication::*};
use ::http::{HeaderMap, StatusCode};
use axum::{
    Json,
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
};

#[utoipa::path(
    get,
    path = "/web/me",
    responses((status = 200, body = User), (status = "default", body = super::ErrorResponse)),
)]
pub(super) async fn me(State(s): State<Core>, headers: HeaderMap) -> AuthResult<Json<User>> {
    Ok(Json(s.current_user(&dashboard_token(&headers)?).await?))
}
#[utoipa::path(
    delete,
    path = "/web/session",
    params(("X-Waymark-CSRF" = String, Header)),
    responses((status = 204), (status = "default", body = super::ErrorResponse)),
)]
pub(super) async fn logout(State(s): State<Core>, headers: HeaderMap) -> AuthResult<Response> {
    s.logout(
        cookie(&headers, super::DASHBOARD_COOKIE)?
            .as_deref()
            .unwrap_or(""),
    )
    .await?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    let config = &s.0.config;
    set_cookie(
        &mut response,
        super::SESSION_COOKIE,
        "",
        "/",
        0,
        Some(&config.zone),
    );
    set_cookie(
        &mut response,
        super::DASHBOARD_COOKIE,
        "",
        "/",
        0,
        Some(&config.hostname),
    );
    Ok(response)
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionsQuery {
    user_id: Option<String>,
}
/// `user_id` lists another user's sessions; only administrators may.
#[utoipa::path(
    get, path = "/web/sessions",
    params(("user_id" = Option<String>, Query)),
    responses((status = 200, body = Vec<Session>), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn sessions(
    State(s): State<Core>,
    headers: HeaderMap,
    query: Result<Query<SessionsQuery>, axum::extract::rejection::QueryRejection>,
) -> AuthResult<Json<Vec<Session>>> {
    let Query(query) =
        query.map_err(|_| AuthError::new(ErrorKind::InvalidRequest, "invalid_query"))?;
    let sessions = s
        .list_browser_sessions(&dashboard_token(&headers)?, query.user_id.as_deref())
        .await?;
    Ok(Json(sessions))
}
#[utoipa::path(
    delete, path = "/web/sessions/{session_id}",
    params(("session_id" = String, Path), ("X-Waymark-CSRF" = String, Header)),
    responses((status = 204), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn revoke(
    State(s): State<Core>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<Response> {
    let result = s
        .revoke_browser_session(&dashboard_token(&headers)?, &session_id)
        .await;
    match result {
        Ok(()) => Ok(StatusCode::NO_CONTENT.into_response()),
        // An unknown session is already revoked.
        Err(e) if e.kind() == Kind::NotFound => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(e) => Err(e.into()),
    }
}
