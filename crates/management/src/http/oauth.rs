//! OAuth browser entry point and SSO consent adapters.
mod token;
pub(super) use token::router;

use super::{PageQuery, body, cookie, dashboard_token, page, set_cookie};
use crate::{
    Core,
    authentication::{AuthError, AuthResult},
    oauth::*,
};
use axum::{
    Json, Router,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use http::{HeaderMap, StatusCode};
use serde::Deserialize;

pub(super) fn dashboard_router() -> Router<Core> {
    Router::new()
        .route("/web/oauth/consents/{id}", get(detail))
        .route(
            "/web/oauth/consents/{id}/decision",
            axum::routing::post(decision),
        )
        .route("/web/oauth/approvals", get(list))
        .route("/web/oauth/approvals/{id}", axum::routing::delete(revoke))
}

pub(super) async fn authorize(
    State(core): State<Core>,
    input: Result<Query<OAuthAuthorizationRequest>, QueryRejection>,
) -> AuthResult<Response> {
    let Query(request) = input.map_err(|_| AuthError::new(400, "invalid_request"))?;
    let metadata = fetch_client_metadata(&request.client_id).await?;
    // An untrusted callback never receives a redirect, including error redirects.
    metadata.validate(&request)?;
    match core.request_oauth_consent(request.clone(), metadata).await {
        Ok(consent) => {
            let mut response = Redirect::to(&format!("/mcp?id={}", consent.id)).into_response();
            set_cookie(
                &mut response,
                &cookie_name(&consent.id),
                &consent.binding_token,
                "/",
                600,
                None,
            );
            Ok(response)
        }
        Err(error) if error.status == 400 => {
            let mut redirect = reqwest::Url::parse(&request.error_redirect(error.code))
                .expect("validated callback");
            redirect
                .query_pairs_mut()
                .append_pair("iss", &format!("https://{}", core.0.config.hostname));
            Ok(Redirect::to(redirect.as_str()).into_response())
        }
        Err(error) => Err(error),
    }
}
fn cookie_name(id: &str) -> String {
    format!("__Host-waymark_oauth_{id}")
}
fn binding(headers: &HeaderMap, id: &str) -> AuthResult<String> {
    cookie(headers, &cookie_name(id))?.ok_or_else(|| AuthError::new(404, "oauth_consent_unknown"))
}

#[utoipa::path(get, path = "/web/oauth/consents/{id}", operation_id = "get_oauth_consent", params(("id" = String, Path)),
    responses((status = 200, body = OAuthConsentDetails), (status = "default", body = super::ErrorResponse)))]
pub(super) async fn detail(
    State(core): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<Json<OAuthConsentDetails>> {
    Ok(Json(
        core.oauth_consent(&dashboard_token(&headers)?, &binding(&headers, &id)?, &id)
            .await?,
    ))
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct OAuthConsentDecision {
    approve: bool,
}
#[utoipa::path(post, path = "/web/oauth/consents/{id}/decision", operation_id = "decide_oauth_consent",
    params(("id" = String, Path), ("X-Waymark-CSRF" = String, Header)), request_body = OAuthConsentDecision,
    responses((status = 200, body = OAuthDecision), (status = "default", body = super::ErrorResponse)))]
pub(super) async fn decision(
    State(core): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
    input: Result<Json<OAuthConsentDecision>, JsonRejection>,
) -> AuthResult<Json<OAuthDecision>> {
    let input = body(input)?;
    Ok(Json(
        core.decide_oauth_consent(
            &dashboard_token(&headers)?,
            &binding(&headers, &id)?,
            &id,
            input.approve,
        )
        .await?,
    ))
}
#[utoipa::path(get, path = "/web/oauth/approvals", operation_id = "list_oauth_approvals",
    params(("page_size" = Option<usize>, Query), ("page_token" = Option<String>, Query), ("revoked" = Option<bool>, Query)),
    responses((status = 200, body = super::Page<OAuthApproval>), (status = "default", body = super::ErrorResponse)))]
pub(super) async fn list(
    State(core): State<Core>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> AuthResult<Json<super::Page<OAuthApproval>>> {
    let Query(query) = query.map_err(|_| AuthError::new(400, "invalid_query"))?;
    if query.disabled.is_some() || query.user_id.is_some() || query.client_id.is_some() {
        return Err(AuthError::new(400, "invalid_query"));
    }
    let items = core
        .oauth_approvals(&dashboard_token(&headers)?)
        .await?
        .into_iter()
        .filter(|a| query.revoked.is_none_or(|r| r == a.revoked))
        .collect();
    page(items, &query)
}
#[utoipa::path(delete, path = "/web/oauth/approvals/{id}", operation_id = "revoke_oauth_approval",
    params(("id" = String, Path), ("X-Waymark-CSRF" = String, Header)),
    responses((status = 204), (status = "default", body = super::ErrorResponse)))]
pub(super) async fn revoke(
    State(core): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<StatusCode> {
    core.revoke_oauth_approval(&dashboard_token(&headers)?, &id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
