//! Application layer behind the `Core` façade. Each module adds the `impl Core` methods for one
//! area of the spec; `hub` holds live Interconnect sessions and `runtime` owns task lifetime.
mod accounts;
pub(crate) mod authentication;
mod authorization;
mod cloudflare;
mod hub;
mod installations;
mod interconnect;
mod oauth;
mod routes;
mod runtime;
mod sign_in;
pub(crate) use hub::InterconnectHub;
pub use installations::AuthenticatedConnection;
pub(super) use oauth::CONSENT_SECONDS;
pub(super) use runtime::CoreContext;
pub(crate) use runtime::Write;

pub(crate) fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}
