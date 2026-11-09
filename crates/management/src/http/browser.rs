//! Central session inventory, revocation and logout adapters.
use super::{PageQuery, cookie, page, session, set_cookie};
use crate::{Core, authentication::*};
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
    Ok(Json(s.current_user(&session(&headers)?).await?))
}
#[utoipa::path(
    delete,
    path = "/web/session",
    params(("X-Waymark-CSRF" = String, Header)),
    responses((status = 204), (status = "default", body = super::ErrorResponse)),
)]
pub(super) async fn logout(State(s): State<Core>, headers: HeaderMap) -> AuthResult<Response> {
    s.logout(
        cookie(&headers, "waymark_session")?
            .as_deref()
            .unwrap_or(""),
    )
    .await?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    set_cookie(
        &mut response,
        "waymark_session",
        "",
        "/",
        0,
        Some(&s.0.config.zone),
    );
    Ok(response)
}
pub(super) async fn sessions(
    State(s): State<Core>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, axum::extract::rejection::QueryRejection>,
) -> AuthResult<Json<super::Page<Session>>> {
    let Query(query) = query.map_err(|_| AuthError::new(400, "invalid_query"))?;
    let sessions = s
        .list_browser_sessions(&session(&headers)?, query.user_id.as_deref())
        .await?
        .into_iter()
        .filter(|s| query.revoked.is_none_or(|r| s.revoked == r))
        .collect();
    page(sessions, &query)
}
pub(super) async fn revoke(
    State(s): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<Response> {
    let result = s
        .mutate_account(
            &session(&headers)?,
            AccountOperation::RevokeSession(id),
            serde_json::from_value(
                serde_json::json!({"request_id":uuid::Uuid::new_v4().to_string()}),
            )
            .expect("internal request"),
        )
        .await;
    match result {
        Ok(_) => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(e) if e.status == 404 => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(e) => Err(e),
    }
}
