//! Application layer behind the `Core` façade. Each module adds the `impl Core` methods for one
//! area of the spec; `hub` holds live Interconnect sessions and `runtime` owns task lifetime.
mod accounts;
pub(crate) mod authentication;
mod hub;
mod installations;
mod interconnect;
mod oauth;
mod provider;
mod registrations;
mod runtime;
mod sign_in;
pub(crate) use hub::InterconnectHub;
pub(super) use runtime::CoreContext;
use waymark_protocol::{ErrorCode, OperationError};

pub(crate) fn error(code: ErrorCode, reason: &str) -> OperationError {
    OperationError::new(code, reason)
}
pub(crate) fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}
