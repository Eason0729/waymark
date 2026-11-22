//! Dashboard contract generated from the payloads used by the HTTP handlers.
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(paths(
    super::authentication::sign_in,
    super::authentication::challenge,
    super::authentication::security,
    super::authentication::password,
    super::authentication::disable,
    super::authentication::replace,
    super::authentication::enroll,
    super::authentication::confirm,
    super::authentication::cancel,
    super::authentication::status,
    super::authentication::reset_password,
    super::authentication::reset_mfa,
    super::authentication::create,
    super::authentication::users,
    super::authentication::get_user,
    super::authentication::delete,
    super::browser::sessions,
    super::browser::revoke,
    super::browser::me,
    super::browser::logout,
    super::installations::list,
    super::installations::detail,
    super::installations::decision,
    super::installations::delete,
    super::domains::list,
    super::domains::detail,
    super::domains::delete,
    super::oauth::detail,
    super::oauth::decision,
    super::oauth::list,
    super::oauth::revoke,
))]
pub struct DashboardApi;

pub fn document() -> utoipa::openapi::OpenApi {
    DashboardApi::openapi()
}
