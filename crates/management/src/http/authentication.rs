//! Account and authentication HTTP handlers: parse the request, call `Core`, shape the response.
use super::{PageQuery, account_command_body, body, cookie, dashboard_token, page, set_cookie};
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
const LOGIN_CHALLENGE_COOKIE: &str = "waymark_login_challenge";
const LOGIN_CHALLENGE_PATH: &str = "/web/session";

/// A completed login sets the session cookie and clears the challenge cookie; a pending login
/// (202) sets only the challenge cookie.
fn login_response(core: &Core, login: BrowserLogin) -> Response {
    let policy = &core.authentication().expect("configured").policy;
    let status = if login.challenge_token.is_some() {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    let mut response = (status, Json(login.body)).into_response();
    if let (Some(token), Some(dashboard)) = (login.session_token, login.dashboard_token) {
        let lifetime = policy.session_lifetime.as_secs();
        let config = &core.0.config;
        set_cookie(
            &mut response,
            super::SESSION_COOKIE,
            &token,
            "/",
            lifetime,
            Some(&config.zone),
        );
        set_cookie(
            &mut response,
            super::DASHBOARD_COOKIE,
            &dashboard,
            "/",
            lifetime,
            Some(&config.hostname),
        );
        set_cookie(
            &mut response,
            LOGIN_CHALLENGE_COOKIE,
            "",
            LOGIN_CHALLENGE_PATH,
            0,
            None,
        );
    }
    if let Some(token) = login.challenge_token {
        let lifetime = policy.challenge_lifetime.as_secs();
        set_cookie(
            &mut response,
            LOGIN_CHALLENGE_COOKIE,
            &token,
            LOGIN_CHALLENGE_PATH,
            lifetime,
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
    let previous = cookie(&headers, LOGIN_CHALLENGE_COOKIE)?;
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
    let binding = cookie(&headers, LOGIN_CHALLENGE_COOKIE)?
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
#[utoipa::path(
    get, path = "/web/me/security",
    responses((status = 200, body = AccountSecurity), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn security(
    State(s): State<Core>,
    headers: HeaderMap,
) -> AuthResult<Json<AccountSecurity>> {
    Ok(Json(s.account_security(&dashboard_token(&headers)?).await?))
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ProofBody {
    request_id: String,
    proof: Option<Proof>,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ChangePasswordBody {
    request_id: String,
    proof: Option<Proof>,
    new_password: String,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfirmTotpBody {
    request_id: String,
    proof: Option<Proof>,
    totp: String,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ChangeStatusBody {
    request_id: String,
    admin: Option<bool>,
    disabled: Option<bool>,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ResetPasswordBody {
    request_id: String,
    proof: Option<Proof>,
    password: String,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct EnrollUserBody {
    request_id: String,
    name: String,
    password: String,
    #[serde(default)]
    admin: bool,
}

type JsonBody = Result<Json<Value>, JsonRejection>;

async fn execute(core: &Core, headers: &HeaderMap, request: AccountRequest) -> AuthResult<Value> {
    core.execute_account_command(&dashboard_token(headers)?, request)
        .await
}

/// Commands without a request body get a fresh `request_id`; an unknown target is not an error.
pub(super) async fn execute_without_body(
    core: &Core,
    headers: &HeaderMap,
    command: AccountCommand,
) -> AuthResult<Response> {
    let request = AccountRequest {
        request_id: uuid::Uuid::new_v4().to_string(),
        proof: None,
        command,
    };
    match execute(core, headers, request).await {
        Ok(_) => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(e) if e.status == 404 => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(e) => Err(e),
    }
}

fn proof_request(body: ProofBody, command: AccountCommand) -> AccountRequest {
    AccountRequest {
        request_id: body.request_id,
        proof: body.proof,
        command,
    }
}

#[utoipa::path(
    post, path = "/web/me/password",
    params(("X-Waymark-CSRF" = String, Header)),
    request_body = ChangePasswordBody,
    responses((status = 204), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn password(
    State(core): State<Core>,
    headers: HeaderMap,
    input: JsonBody,
) -> AuthResult<Response> {
    let body: ChangePasswordBody = account_command_body(input)?;
    let command = AccountCommand::ChangePassword {
        new_password: body.new_password,
    };
    let request = AccountRequest {
        request_id: body.request_id,
        proof: body.proof,
        command,
    };
    execute(&core, &headers, request).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
#[utoipa::path(
    post, path = "/web/me/totp/disable",
    params(("X-Waymark-CSRF" = String, Header)),
    request_body = ProofBody,
    responses((status = 204), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn disable(
    State(core): State<Core>,
    headers: HeaderMap,
    input: JsonBody,
) -> AuthResult<Response> {
    let request = proof_request(account_command_body(input)?, AccountCommand::DisableTotp);
    execute(&core, &headers, request).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
#[utoipa::path(
    post, path = "/web/me/recovery-codes",
    params(("X-Waymark-CSRF" = String, Header)),
    request_body = ProofBody,
    responses((status = 200, body = RecoveryCodes), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn replace(
    State(core): State<Core>,
    headers: HeaderMap,
    input: JsonBody,
) -> AuthResult<Response> {
    let body = account_command_body(input)?;
    let request = proof_request(body, AccountCommand::ReplaceRecoveryCodes);
    Ok(Json(execute(&core, &headers, request).await?).into_response())
}
#[utoipa::path(
    post, path = "/web/me/totp/enroll",
    params(("X-Waymark-CSRF" = String, Header)),
    request_body = ProofBody,
    responses((status = 201, body = TotpEnrollment), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn enroll(
    State(core): State<Core>,
    headers: HeaderMap,
    input: JsonBody,
) -> AuthResult<Response> {
    let request = proof_request(account_command_body(input)?, AccountCommand::EnrollTotp);
    let result = execute(&core, &headers, request).await?;
    Ok((StatusCode::CREATED, Json(result)).into_response())
}
#[utoipa::path(
    post, path = "/web/me/totp/{enrollment_id}/confirm",
    params(("enrollment_id" = String, Path), ("X-Waymark-CSRF" = String, Header)),
    request_body = ConfirmTotpBody,
    responses((status = 200, body = RecoveryCodes), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn confirm(
    State(core): State<Core>,
    Path(enrollment_id): Path<String>,
    headers: HeaderMap,
    input: JsonBody,
) -> AuthResult<Response> {
    let body: ConfirmTotpBody = account_command_body(input)?;
    let request = AccountRequest {
        request_id: body.request_id,
        proof: body.proof,
        command: AccountCommand::ConfirmTotp {
            enrollment_id,
            totp: body.totp,
        },
    };
    Ok(Json(execute(&core, &headers, request).await?).into_response())
}
#[utoipa::path(
    delete, path = "/web/me/totp/{enrollment_id}",
    params(("enrollment_id" = String, Path), ("X-Waymark-CSRF" = String, Header)),
    responses((status = 204), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn cancel(
    State(core): State<Core>,
    Path(enrollment_id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<Response> {
    execute_without_body(
        &core,
        &headers,
        AccountCommand::CancelTotp { enrollment_id },
    )
    .await
}
#[utoipa::path(
    patch, path = "/web/users/{user_id}",
    params(("user_id" = String, Path), ("X-Waymark-CSRF" = String, Header)),
    request_body = ChangeStatusBody,
    responses((status = 200, body = User), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn status(
    State(core): State<Core>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    input: JsonBody,
) -> AuthResult<Response> {
    let body: ChangeStatusBody = account_command_body(input)?;
    let request = AccountRequest {
        request_id: body.request_id,
        proof: None,
        command: AccountCommand::ChangeStatus {
            user_id,
            admin: body.admin,
            disabled: body.disabled,
        },
    };
    Ok(Json(execute(&core, &headers, request).await?).into_response())
}
#[utoipa::path(
    post, path = "/web/users/{user_id}/password",
    params(("user_id" = String, Path), ("X-Waymark-CSRF" = String, Header)),
    request_body = ResetPasswordBody,
    responses((status = 204), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn reset_password(
    State(core): State<Core>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    input: JsonBody,
) -> AuthResult<Response> {
    let body: ResetPasswordBody = account_command_body(input)?;
    let request = AccountRequest {
        request_id: body.request_id,
        proof: body.proof,
        command: AccountCommand::ResetPassword {
            user_id,
            password: body.password,
        },
    };
    execute(&core, &headers, request).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
#[utoipa::path(
    post, path = "/web/users/{user_id}/mfa/reset",
    params(("user_id" = String, Path), ("X-Waymark-CSRF" = String, Header)),
    request_body = ProofBody,
    responses((status = 204), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn reset_mfa(
    State(core): State<Core>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    input: JsonBody,
) -> AuthResult<Response> {
    let body = account_command_body(input)?;
    let request = proof_request(body, AccountCommand::ResetMfa { user_id });
    execute(&core, &headers, request).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
#[utoipa::path(
    post, path = "/web/users",
    params(("X-Waymark-CSRF" = String, Header)),
    request_body = EnrollUserBody,
    responses((status = 201, body = User), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn create(
    State(core): State<Core>,
    headers: HeaderMap,
    input: JsonBody,
) -> AuthResult<Response> {
    let body: EnrollUserBody = account_command_body(input)?;
    let request = AccountRequest {
        request_id: body.request_id,
        proof: None,
        command: AccountCommand::EnrollUser {
            name: body.name,
            password: body.password,
            admin: body.admin,
        },
    };
    let result = execute(&core, &headers, request).await?;
    Ok((StatusCode::CREATED, Json(result)).into_response())
}
#[utoipa::path(
    get, path = "/web/users",
    params(("page_size" = Option<usize>, Query), ("page_token" = Option<String>, Query), ("disabled" = Option<bool>, Query)),
    responses((status = 200, body = super::Page<User>), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn users(
    State(s): State<Core>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, axum::extract::rejection::QueryRejection>,
) -> AuthResult<Json<super::Page<User>>> {
    let Query(query) = query.map_err(|_| AuthError::new(400, "invalid_query"))?;
    let users = s
        .list_users(&dashboard_token(&headers)?)
        .await?
        .into_iter()
        .filter(|u| query.disabled.is_none_or(|d| u.disabled == d))
        .collect();
    page(users, &query)
}
#[utoipa::path(
    get, path = "/web/users/{user_id}",
    params(("user_id" = String, Path)),
    responses((status = 200, body = User), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn get_user(
    State(s): State<Core>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<Json<User>> {
    let users = s.list_users(&dashboard_token(&headers)?).await?;
    Ok(Json(
        users
            .into_iter()
            .find(|u| u.id == id)
            .ok_or_else(|| AuthError::new(404, "user_unknown"))?,
    ))
}

#[utoipa::path(
    delete, path = "/web/users/{user_id}",
    params(("user_id" = String, Path), ("X-Waymark-CSRF" = String, Header)),
    responses((status = 204), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn delete(
    State(core): State<Core>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
) -> AuthResult<Response> {
    execute_without_body(&core, &headers, AccountCommand::DeleteUser { user_id }).await
}
