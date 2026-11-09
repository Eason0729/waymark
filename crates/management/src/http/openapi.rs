//! Dashboard contract generated from the payloads used by the HTTP handlers.
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(paths(
    super::authentication::sign_in,
    super::authentication::challenge,
    super::browser::me,
    super::browser::logout,
    super::installations::list,
    super::installations::detail,
    super::installations::decision,
    super::domains::list,
    super::domains::detail,
    super::domains::delete,
))]
pub struct DashboardApi;

pub fn document() -> utoipa::openapi::OpenApi {
    DashboardApi::openapi()
}
