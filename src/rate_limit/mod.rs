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
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Set by the tunnel listener, never inferred from a request header.
#[derive(Clone, Copy)]
pub struct TunnelRequest {
    pub peer: SocketAddr,
}
/// The address that per-IP limits count. One visitor can hold a whole IPv6 /64, which counts as
/// one address.
pub fn client_ip<B>(request: &Request<B>) -> Option<IpAddr> {
    let ip = visitor_ip(request)?.to_canonical();
    Some(match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64)).into(),
    })
}
fn visitor_ip<B>(request: &Request<B>) -> Option<IpAddr> {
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
