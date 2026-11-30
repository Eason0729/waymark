//! Account and authentication HTTP handlers: parse the request, call `Core`, shape the response.
use super::{body, cookie, dashboard_token, set_cookie};
use crate::management::{Core, Error, Kind, authentication::*};
use ::http::{HeaderMap, StatusCode};
use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    response::{IntoResponse, Response},
};
use serde::Deserialize;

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
use crate::protocol::cookies::LOGIN_CHALLENGE_COOKIE;
const LOGIN_CHALLENGE_PATH: &str = "/web/session";

/// A completed login sets the session cookie and clears the challenge cookie; a pending login
/// (202) sets only the challenge cookie.
fn login_response(core: &Core, login: BrowserLogin) -> Response {
    let policy = &core.authentication().expect("configured").policy;
    match login {
        BrowserLogin::Session {
            info,
            session_token,
            dashboard_token,
        } => {
            let mut response = (StatusCode::OK, Json(info)).into_response();
            let lifetime = policy.session_lifetime.as_secs();
            let config = &core.0.config;
            set_cookie(
                &mut response,
                super::SESSION_COOKIE,
                &session_token,
                "/",
                lifetime,
                Some(&config.zone),
            );
            set_cookie(
                &mut response,
                super::DASHBOARD_COOKIE,
                &dashboard_token,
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
            response
        }
        BrowserLogin::Challenge {
            challenge,
            challenge_token,
        } => {
            let mut response = (StatusCode::ACCEPTED, Json(challenge)).into_response();
            set_cookie(
                &mut response,
                LOGIN_CHALLENGE_COOKIE,
                &challenge_token,
                LOGIN_CHALLENGE_PATH,
                policy.challenge_lifetime.as_secs(),
                None,
            );
            response
        }
    }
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
        return Err(AuthError::new(ErrorKind::InvalidRequest, "invalid_request"));
    }
    let binding = cookie(&headers, LOGIN_CHALLENGE_COOKIE)?
        .ok_or_else(|| AuthError::new(ErrorKind::Conflict, "challenge_unavailable"))?;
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
    proof: Option<Proof>,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ChangePasswordBody {
    proof: Option<Proof>,
    new_password: String,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct EnrollTotpBody {
    proof: Option<Proof>,
    /// Code length: 6 (default) or 8.
    #[serde(default = "six_digits")]
    digits: u32,
}
fn six_digits() -> u32 {
    6
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfirmTotpBody {
    totp: String,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ChangeStatusBody {
    admin: Option<bool>,
    disabled: Option<bool>,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ResetPasswordBody {
    proof: Option<Proof>,
    password: String,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct EnrollUserBody {
    name: String,
    password: String,
    #[serde(default)]
    admin: bool,
}

type JsonBody<T> = Result<Json<T>, JsonRejection>;

/// Changes without a request body; an unknown target is not an error.
fn no_content(result: Result<(), Error>) -> AuthResult<Response> {
    match result {
        Ok(()) => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(e) if e.kind() == Kind::NotFound => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(e) => Err(e.into()),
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
    input: JsonBody<ChangePasswordBody>,
) -> AuthResult<StatusCode> {
    let input = body(input)?;
    core.change_password(
        &dashboard_token(&headers)?,
        input.proof.as_ref(),
        &input.new_password,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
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
    input: JsonBody<ProofBody>,
) -> AuthResult<StatusCode> {
    let input = body(input)?;
    core.disable_totp(&dashboard_token(&headers)?, input.proof.as_ref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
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
    input: JsonBody<ProofBody>,
) -> AuthResult<Json<RecoveryCodes>> {
    let input = body(input)?;
    let codes = core
        .replace_recovery_codes(&dashboard_token(&headers)?, input.proof.as_ref())
        .await?;
    Ok(Json(codes))
}
#[utoipa::path(
    post, path = "/web/me/totp/enroll",
    params(("X-Waymark-CSRF" = String, Header)),
    request_body = EnrollTotpBody,
    responses((status = 201, body = TotpEnrollment), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn enroll(
    State(core): State<Core>,
    headers: HeaderMap,
    input: JsonBody<EnrollTotpBody>,
) -> AuthResult<(StatusCode, Json<TotpEnrollment>)> {
    let input = body(input)?;
    let enrollment = core
        .enroll_totp(
            &dashboard_token(&headers)?,
            input.proof.as_ref(),
            input.digits,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(enrollment)))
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
    input: JsonBody<ConfirmTotpBody>,
) -> AuthResult<Json<RecoveryCodes>> {
    let input = body(input)?;
    let codes = core
        .confirm_totp(&dashboard_token(&headers)?, &enrollment_id, &input.totp)
        .await?;
    Ok(Json(codes))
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
    no_content(
        core.cancel_totp(&dashboard_token(&headers)?, &enrollment_id)
            .await,
    )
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
    input: JsonBody<ChangeStatusBody>,
) -> AuthResult<Json<User>> {
    let input = body(input)?;
    let user = core
        .change_user_status(
            &dashboard_token(&headers)?,
            &user_id,
            input.admin,
            input.disabled,
        )
        .await?;
    Ok(Json(user))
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
    input: JsonBody<ResetPasswordBody>,
) -> AuthResult<StatusCode> {
    let input = body(input)?;
    core.reset_password(
        &dashboard_token(&headers)?,
        input.proof.as_ref(),
        &user_id,
        &input.password,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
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
    input: JsonBody<ProofBody>,
) -> AuthResult<StatusCode> {
    let input = body(input)?;
    core.reset_mfa(&dashboard_token(&headers)?, input.proof.as_ref(), &user_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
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
    input: JsonBody<EnrollUserBody>,
) -> AuthResult<(StatusCode, Json<User>)> {
    let input = body(input)?;
    let user = core
        .enroll_user(
            &dashboard_token(&headers)?,
            &input.name,
            &input.password,
            input.admin,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(user)))
}
#[utoipa::path(
    get, path = "/web/users",
    responses((status = 200, body = Vec<User>), (status = "default", body = super::ErrorResponse))
)]
pub(super) async fn users(
    State(s): State<Core>,
    headers: HeaderMap,
) -> AuthResult<Json<Vec<User>>> {
    Ok(Json(s.list_users(&dashboard_token(&headers)?).await?))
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
    Ok(Json(s.user(&dashboard_token(&headers)?, &id).await?))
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
    no_content(
        core.delete_user(&dashboard_token(&headers)?, &user_id)
            .await,
    )
}
