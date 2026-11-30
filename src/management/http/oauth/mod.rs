//! OAuth browser entry point and SSO consent adapters.
mod token;
pub(super) use token::router;

use super::{body, cookie, dashboard_token, set_cookie};
use crate::management::application::CONSENT_SECONDS;
use crate::management::{
    Core, Kind,
    authentication::{AuthError, AuthResult, ErrorKind},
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
    let Query(request) =
        input.map_err(|_| AuthError::new(ErrorKind::InvalidRequest, "invalid_request"))?;
    // A base64url client ID from registration never contains `:`.
    let metadata = if request.client_id.starts_with("https://") {
        fetch_client_metadata(&request.client_id).await?
    } else {
        registered_client_metadata(&request.client_id)?
    };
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
                CONSENT_SECONDS.unsigned_abs(),
                None,
            );
            Ok(response)
        }
        // Rate limits and service failures reach the callback as `temporarily_unavailable`.
        Err(error)
            if matches!(
                error.kind(),
                Kind::InvalidArgument
                    | Kind::ResourceExhausted
                    | Kind::Unavailable
                    | Kind::Internal
            ) =>
        {
            let code = if error.kind() == Kind::InvalidArgument {
                error.code()
            } else {
                "temporarily_unavailable"
            };
            let mut redirect =
                reqwest::Url::parse(&request.error_redirect(code)).expect("validated callback");
            redirect
                .query_pairs_mut()
                .append_pair("iss", &format!("https://{}", core.0.config.hostname));
            Ok(Redirect::to(redirect.as_str()).into_response())
        }
        Err(error) => Err(error.into()),
    }
}
fn cookie_name(id: &str) -> String {
    format!("__Host-waymark_oauth_{id}")
}
fn binding(headers: &HeaderMap, id: &str) -> AuthResult<String> {
    cookie(headers, &cookie_name(id))?
        .ok_or_else(|| AuthError::new(ErrorKind::NotFound, "oauth_consent_unknown"))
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
    responses((status = 200, body = Vec<OAuthApproval>), (status = "default", body = super::ErrorResponse)))]
pub(super) async fn list(
    State(core): State<Core>,
    headers: HeaderMap,
) -> AuthResult<Json<Vec<OAuthApproval>>> {
    Ok(Json(
        core.oauth_approvals(&dashboard_token(&headers)?).await?,
    ))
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
