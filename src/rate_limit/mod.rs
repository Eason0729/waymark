//! Shared request limits and fair streaming for the dashboard and proxy.
mod rate_limits;
mod scheduling;
mod streaming;
pub use rate_limits::{
    Budget, RateLimitConfig, RateLimitError, RateLimiter, RequestPermit, SsoLimiter, Traffic,
    UnclassifiedPermit,
};
pub use streaming::{BodyTiming, ScheduledBody, ScheduledIo};

use axum::extract::ConnectInfo;
use http::Request;
use std::net::{IpAddr, SocketAddr};

/// Set by the tunnel listener, never inferred from a request header.
#[derive(Clone, Copy)]
pub struct TunnelRequest {
    pub peer: SocketAddr,
}
pub fn client_ip<B>(request: &Request<B>) -> Option<IpAddr> {
    if let Some(tunnel) = request.extensions().get::<TunnelRequest>() {
        return request
            .headers()
            .get("cf-connecting-ip")
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse().ok())
            .or(Some(tunnel.peer.ip()));
    }
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| peer.ip())
}
