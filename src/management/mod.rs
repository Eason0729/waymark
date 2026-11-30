//! Management application services with a private relational persistence adapter.
mod application;
pub mod authentication;
mod domain;
pub mod error;
pub mod http;
pub mod oauth;
mod persistence;
mod service;

use crate::protocol::InstallationAccessToken;
pub use application::AuthenticatedConnection;
pub use error::{Error, Kind};
pub use persistence::AssignedTunnel;
use std::sync::Arc;

/// Cloudflare zone and the hostname serving Core.
#[derive(Clone)]
pub struct CoreConfig {
    pub zone: String,
    pub hostname: String,
}

/// A dashboard route, including activity derived from the current installation session.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[schema(as = DomainRegistration)]
pub struct RouteDetails {
    pub id: String,
    pub hostname: String,
    pub client_id: String,
    pub active: bool,
}

/// Cloudflare account, zone and the HTTP or Unix socket service reached by each tunnel.
/// The authenticated API client is supplied separately to `start_cloudflare`.
#[derive(Clone, Debug)]
pub struct CloudflareConfig {
    pub account_id: String,
    pub zone_id: String,
    pub proxy_service: String,
}

/// Management application service implementing the generated Interconnect server trait.
/// Clones share persistence, session coordination and supervised application tasks.
#[derive(Clone)]
pub struct Core(Arc<application::CoreContext>);

impl Core {
    pub fn rate_limiter(&self) -> crate::rate_limit::RateLimiter {
        self.0.limiter.clone()
    }
}
