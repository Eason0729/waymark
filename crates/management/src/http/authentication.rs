//! Account and authentication HTTP payloads; application services own decisions.
use super::{PageQuery, body, cookie, mutate, page, session, set_cookie};
use crate::{Core, authentication::*};
use ::http::{HeaderMap, StatusCode};
use axum::{
    Json,
    extract::{Path, Query, State, rejection::JsonRejection},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct SignIn {
    name: String,
    password: String,
    return_url: Option<String>,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Challenge {
    challenge_id: String,
    totp: Option<String>,
    recovery_code: Option<String>,
}
fn login_response(service: &Core, result: BrowserLogin) -> Response {
    let pending = result.challenge_token.is_some();
    let mut response = (
        if pending {
            StatusCode::ACCEPTED
        } else {
            StatusCode::OK
        },
        Json(result.body),
    )
        .into_response();
    if let Some(token) = result.session_token {
        set_cookie(
            &mut response,
            "waymark_session",
            &token,
            "/",
            service
                .authentication()
                .expect("configured")
                .config
                .session_lifetime
                .as_secs(),
            Some(&service.0.config.zone),
        );
        set_cookie(
            &mut response,
            "waymark_login_challenge",
            "",
            "/web/session",
            0,
            None,
        );
    }
    if let Some(token) = result.challenge_token {
        set_cookie(
            &mut response,
            "waymark_login_challenge",
            &token,
            "/web/session",
            service
                .authentication()
                .expect("configured")
                .config
                .challenge_lifetime
                .as_secs(),
            None,
        );
    }
    response
}
#[utoipa::path(
    post,
    path = "/web/session",
    params(("X-Waymark-CSRF" = String, Header)),
    request_body = SignIn,
    responses((status = 200, body = SessionInfo), (status = 202, body = LoginChallenge), (status = "default", body = super::ErrorResponse)),
)]
pub(super) async fn sign_in(
    State(s): State<Core>,
    headers: HeaderMap,
    input: Result<Json<SignIn>, JsonRejection>,
) -> AuthResult<Response> {
    let input = body(input)?;
    let previous = cookie(&headers, "waymark_login_challenge")?;
    let result = s
        .sign_in_with_return_url(
            &input.name,
            &input.password,
            previous.as_deref(),
            input.return_url.as_deref(),
        )
        .await?;
    Ok(login_response(&s, result))
}
#[utoipa::path(
    post,
    path = "/web/session/challenge",
    params(("X-Waymark-CSRF" = String, Header)),
    request_body = Challenge,
    responses((status = 200, body = SessionInfo), (status = "default", body = super::ErrorResponse)),
)]
pub(super) async fn challenge(
    State(s): State<Core>,
    headers: HeaderMap,
    input: Result<Json<Challenge>, JsonRejection>,
) -> AuthResult<Response> {
    let input = body(input)?;
    if input.challenge_id.is_empty() || input.totp.is_some() == input.recovery_code.is_some() {
        return Err(AuthError::new(400, "invalid_request"));
    }
    let binding = cookie(&headers, "waymark_login_challenge")?
        .ok_or_else(|| AuthError::new(409, "challenge_unavailable"))?;
    let result = s
        .complete_login_challenge(
            &input.challenge_id,
            &binding,
            input.totp.as_deref(),
            input.recovery_code.as_deref(),
        )
        .await?;
    Ok(login_response(&s, result))
}
pub(super) async fn security(
    State(s): State<Core>,
    headers: HeaderMap,
) -> AuthResult<Json<AccountSecurity>> {
    Ok(Json(s.account_security(&session(&headers)?).await?))
}
macro_rules! own {
 ($name:ident,$operation:ident,[$($field:literal),*])=>{pub(super) async fn $name(State(s):State<Core>,headers:HeaderMap,input:Result<Json<Value>,JsonRejection>)->AuthResult<Response>{let value=mutate(s,headers,AccountOperation::$operation,input,&["request_id",$( $field, )*]).await?;let _=value;Ok(StatusCode::NO_CONTENT.into_response())}};
}
own!(password, Password, ["new_password", "proof"]);
own!(disable, DisableTotp, ["proof"]);
pub(super) async fn replace(
    State(s): State<Core>,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
) -> AuthResult<Response> {
    Ok(mutate(
        s,
        headers,
        AccountOperation::ReplaceRecoveryCodes,
        input,
        &["request_id", "proof"],
    )
    .await?
    .into_response())
}
pub(super) async fn enroll(
    State(s): State<Core>,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
) -> AuthResult<Response> {
    Ok((
        StatusCode::CREATED,
        mutate(
            s,
            headers,
            AccountOperation::BeginTotp,
            input,
            &["request_id", "proof"],
        )
        .await?,
    )
        .into_response())
}
macro_rules! target {
 ($name:ident,$operation:ident,[$($field:literal),*])=>{pub(super) async fn $name(State(s):State<Core>,Path(id):Path<String>,headers:HeaderMap,input:Result<Json<Value>,JsonRejection>)->AuthResult<Response>{let value=mutate(s,headers,AccountOperation::$operation(id),input,&["request_id",$( $field, )*]).await?; Ok(if matches!(stringify!($operation),"ResetPassword"|"ResetMfa") {StatusCode::NO_CONTENT.into_response()} else {value.into_response()})}};
}
target!(confirm, ConfirmTotp, ["totp", "proof"]);
pub(super) async fn cancel(
    State(s): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<Response> {
    let result = s
        .mutate_account(
            &session(&headers)?,
            AccountOperation::CancelTotp(id),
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
target!(status, Status, ["admin", "disabled"]);
target!(reset_password, ResetPassword, ["password", "proof"]);
target!(reset_mfa, ResetMfa, ["proof"]);
pub(super) async fn create(
    State(s): State<Core>,
    headers: HeaderMap,
    input: Result<Json<Value>, JsonRejection>,
) -> AuthResult<Response> {
    Ok((
        StatusCode::CREATED,
        mutate(
            s,
            headers,
            AccountOperation::Create,
            input,
            &["request_id", "name", "password", "admin"],
        )
        .await?,
    )
        .into_response())
}
pub(super) async fn users(
    State(s): State<Core>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, axum::extract::rejection::QueryRejection>,
) -> AuthResult<Json<super::Page<User>>> {
    let Query(query) = query.map_err(|_| AuthError::new(400, "invalid_query"))?;
    let users = s
        .list_users(&session(&headers)?)
        .await?
        .into_iter()
        .filter(|u| query.disabled.is_none_or(|d| u.disabled == d))
        .collect();
    page(users, &query)
}
pub(super) async fn get_user(
    State(s): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<Json<User>> {
    let users = s.list_users(&session(&headers)?).await?;
    Ok(Json(
        users
            .into_iter()
            .find(|u| u.id == id)
            .ok_or_else(|| AuthError::new(404, "user_unknown"))?,
    ))
}
