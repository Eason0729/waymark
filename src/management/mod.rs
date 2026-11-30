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
use authentication::{AuthenticationPolicy, EncryptionKey};
pub use error::{Error, Kind};
pub use persistence::AssignedTunnel;
use std::{path::PathBuf, sync::Arc, time::SystemTime};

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

/// Cloudflare account, zone and the HTTP or Unix socket service reached by each tunnel, with
/// the authenticated API client.
#[derive(Clone)]
pub struct CloudflareConfig {
    pub account_id: String,
    pub zone_id: String,
    pub proxy_service: String,
    pub client: cloudflare_api::Cloudflare,
}

/// Everything [`Core::start`] needs.
#[derive(Clone)]
pub struct CoreOptions {
    pub config: CoreConfig,
    pub key: EncryptionKey,
    pub policy: AuthenticationPolicy,
    /// The SQLite database file; `None` keeps the database in memory.
    pub database: Option<PathBuf>,
    pub limiter: crate::rate_limit::RateLimiter,
    pub sso_limiter: crate::rate_limit::SsoLimiter,
    /// Without Cloudflare, Core creates no tunnels and publishes no DNS records.
    pub cloudflare: Option<CloudflareConfig>,
    /// Integration tests supply a clock they can advance.
    pub clock: Arc<dyn Fn() -> SystemTime + Send + Sync>,
}

impl CoreOptions {
    /// An in-memory database, the default policy and rate limits, no Cloudflare and the system
    /// clock.
    pub fn new(config: CoreConfig, key: EncryptionKey) -> Self {
        Self {
            config,
            key,
            policy: AuthenticationPolicy::default(),
            database: None,
            limiter: crate::rate_limit::RateLimiter::default(),
            sso_limiter: crate::rate_limit::SsoLimiter::default(),
            cloudflare: None,
            clock: Arc::new(SystemTime::now),
        }
    }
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
