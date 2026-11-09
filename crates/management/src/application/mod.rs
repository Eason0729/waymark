//! Application services: decisions, session coordination and task ownership.
mod accounts;
pub(crate) mod authentication;
mod browser;
mod installations;
mod provider;
mod registrations;
mod runtime;
mod sessions;
pub(crate) mod state;
pub(super) use runtime::Inner;
