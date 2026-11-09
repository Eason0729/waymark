//! Shared request and streaming upload limits for the dashboard and proxy.
use axum::{body::Body, extract::ConnectInfo};
use http::{Request, Response, StatusCode};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;
mod streaming;
pub use streaming::{LimitedBody, LimitedIo};

#[derive(Clone, Copy)]
pub struct Budget {
    pub amount: u64,
    pub window: Duration,
    pub burst: u64,
}
#[derive(Clone, Copy)]
pub struct Limits {
    pub requests: Budget,
    pub upload: Budget,
}
#[derive(Clone)]
pub struct RateLimitConfig {
    pub global: Limits,
    pub authenticated: Limits,
    pub unauthenticated: Limits,
    pub sso_global: Budget,
    pub sso_ip: Budget,
}
fn budget(amount: u64, seconds: u64, burst: u64) -> Budget {
    Budget {
        amount,
        window: Duration::from_secs(seconds),
        burst,
    }
}
impl Default for RateLimitConfig {
    fn default() -> Self {
        let mib = 1024 * 1024;
        Self {
            global: Limits {
                requests: budget(512, 1, 1024),
                upload: budget(32 * mib, 1, 64 * mib),
            },
            authenticated: Limits {
                requests: budget(128, 1, 256),
                upload: budget(8 * mib, 1, 16 * mib),
            },
            unauthenticated: Limits {
                requests: budget(64, 1, 128),
                upload: budget(2 * mib, 1, 4 * mib),
            },
            sso_global: budget(40, 60, 40),
            sso_ip: budget(20, 60, 20),
        }
    }
}
#[derive(Clone)]
struct Bucket {
    config: Budget,
    available: f64,
    at: Instant,
}
impl Bucket {
    fn new(config: Budget, now: Instant) -> Self {
        Self {
            config,
            available: config.burst as f64,
            at: now,
        }
    }
    fn refill(&mut self, now: Instant) {
        self.available = (self.available
            + now.duration_since(self.at).as_secs_f64() * self.config.amount as f64
                / self.config.window.as_secs_f64())
        .min(self.config.burst as f64);
        self.at = now;
    }
    fn delay(&mut self, amount: u64, now: Instant) -> Option<Duration> {
        self.refill(now);
        (self.available < (amount as f64)).then(|| {
            Duration::from_secs_f64(
                ((amount as f64 - self.available) * self.config.window.as_secs_f64()
                    / self.config.amount as f64)
                    .max(0.001),
            )
        })
    }
}
struct Pair {
    requests: Bucket,
    upload: Bucket,
}
impl Pair {
    fn new(config: Limits, now: Instant) -> Self {
        Self {
            requests: Bucket::new(config.requests, now),
            upload: Bucket::new(config.upload, now),
        }
    }
}
struct Ip {
    total: Pair,
    authenticated: Pair,
    unauthenticated: Pair,
    sso: Bucket,
    at: Instant,
}
impl Ip {
    fn new(c: &RateLimitConfig, now: Instant) -> Self {
        Self {
            total: Pair::new(c.authenticated, now),
            authenticated: Pair::new(c.authenticated, now),
            unauthenticated: Pair::new(c.unauthenticated, now),
            sso: Bucket::new(c.sso_ip, now),
            at: now,
        }
    }
}
struct State {
    global: Pair,
    sso: Bucket,
    ips: HashMap<IpAddr, Ip>,
    last_cleanup: Instant,
}
struct Inner {
    config: RateLimitConfig,
    state: Mutex<State>,
    idle: Duration,
}
#[derive(Clone)]
pub struct RateLimiter(Arc<Inner>);
#[derive(Clone, Debug)]
pub struct RateLimitError {
    pub retry_after: Duration,
}
impl std::fmt::Display for RateLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("rate limit exceeded")
    }
}
impl std::error::Error for RateLimitError {}
impl RateLimitError {
    pub fn response(&self) -> Response<Body> {
        Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header(
                "retry-after",
                self.retry_after.as_secs_f64().ceil().max(1.) as u64,
            )
            .body(Body::from("Too many requests"))
            .expect("fixed response")
    }
}
fn charge(buckets: &mut [&mut Bucket], amount: u64, now: Instant) -> Result<(), RateLimitError> {
    let delay = buckets
        .iter_mut()
        .filter_map(|b| b.delay(amount, now))
        .max();
    if let Some(retry_after) = delay {
        return Err(RateLimitError { retry_after });
    }
    for bucket in buckets {
        bucket.available -= amount as f64;
    }
    Ok(())
}
impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(RateLimitConfig::default())
    }
}
impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        for b in [
            config.global.requests,
            config.global.upload,
            config.authenticated.requests,
            config.authenticated.upload,
            config.unauthenticated.requests,
            config.unauthenticated.upload,
            config.sso_global,
            config.sso_ip,
        ] {
            assert!(
                b.amount > 0 && b.burst > 0 && !b.window.is_zero(),
                "rate budgets must be positive"
            );
        }
        let idle = [
            config.global.requests,
            config.global.upload,
            config.authenticated.requests,
            config.authenticated.upload,
            config.unauthenticated.requests,
            config.unauthenticated.upload,
            config.sso_global,
            config.sso_ip,
        ]
        .into_iter()
        .map(|b| Duration::from_secs_f64(b.window.as_secs_f64() * b.burst as f64 / b.amount as f64))
        .max()
        .expect("budgets")
            + Duration::from_secs(120);
        let now = Instant::now();
        Self(Arc::new(Inner {
            idle,
            state: Mutex::new(State {
                global: Pair::new(config.global, now),
                sso: Bucket::new(config.sso_global, now),
                ips: HashMap::new(),
                last_cleanup: now,
            }),
            config,
        }))
    }
    /// Charges global and shared IP request budgets before authentication work.
    pub fn request(&self, ip: IpAddr) -> Result<Upload, RateLimitError> {
        let now = Instant::now();
        let mut s = self.0.state.lock().expect("rate limits");
        if now.duration_since(s.last_cleanup) > Duration::from_secs(120) {
            s.ips.retain(|_, v| now.duration_since(v.at) < self.0.idle);
            s.last_cleanup = now;
        }
        // A new IP cannot allocate state when the global budget is exhausted.
        if let Some(retry_after) = s.global.requests.delay(1, now) {
            return Err(RateLimitError { retry_after });
        }
        let State { global, ips, .. } = &mut *s;
        let entry = ips
            .entry(ip)
            .or_insert_with(|| Ip::new(&self.0.config, now));
        entry.at = now;
        charge(
            &mut [&mut global.requests, &mut entry.total.requests],
            1,
            now,
        )?;
        Ok(Upload {
            limiter: self.clone(),
            ip,
            authenticated: Arc::new(AtomicBool::new(false)),
            rejected: Arc::new(Mutex::new(None)),
        })
    }
    pub fn sso(&self, ip: IpAddr) -> Result<(), RateLimitError> {
        let now = Instant::now();
        let mut s = self.0.state.lock().expect("rate limits");
        let State { sso, ips, .. } = &mut *s;
        let entry = ips
            .entry(ip)
            .or_insert_with(|| Ip::new(&self.0.config, now));
        entry.at = now;
        charge(&mut [sso, &mut entry.sso], 1, now)
    }
}
/// One request's IP and verified identity classification, reused after WebSocket upgrade.
#[derive(Clone)]
pub struct Upload {
    limiter: RateLimiter,
    ip: IpAddr,
    authenticated: Arc<AtomicBool>,
    rejected: Arc<Mutex<Option<RateLimitError>>>,
}
impl Upload {
    /// Charge exactly once after authentication, before invoking the handler or upstream.
    pub fn classify(&mut self, authenticated: bool) -> Result<(), RateLimitError> {
        self.set_authenticated(authenticated);
        let now = Instant::now();
        let mut s = self.limiter.0.state.lock().expect("rate limits");
        let ip = s
            .ips
            .entry(self.ip)
            .or_insert_with(|| Ip::new(&self.limiter.0.config, now));
        ip.at = now;
        charge(
            &mut [if authenticated {
                &mut ip.authenticated.requests
            } else {
                &mut ip.unauthenticated.requests
            }],
            1,
            now,
        )
    }
    /// Update upload limits when an existing stream changes authentication state.
    pub fn set_authenticated(&self, authenticated: bool) {
        self.authenticated.store(authenticated, Ordering::SeqCst);
    }
    pub fn bytes(&self, amount: usize) -> Result<(), RateLimitError> {
        let now = Instant::now();
        let mut s = self.limiter.0.state.lock().expect("rate limits");
        let State { global, ips, .. } = &mut *s;
        let ip = ips
            .entry(self.ip)
            .or_insert_with(|| Ip::new(&self.limiter.0.config, now));
        ip.at = now;
        let group = if self.authenticated.load(Ordering::SeqCst) {
            &mut ip.authenticated
        } else {
            &mut ip.unauthenticated
        };
        let result = charge(
            &mut [&mut global.upload, &mut ip.total.upload, &mut group.upload],
            amount as u64,
            now,
        );
        if let Err(e) = &result {
            *self.rejected.lock().expect("rate rejection") = Some(e.clone());
        }
        result
    }
    pub fn rejection(&self) -> Option<RateLimitError> {
        self.rejected.lock().expect("rate rejection").clone()
    }
    pub fn body(&self, body: Body) -> Body {
        Body::new(LimitedBody::new(body, self.clone()))
    }
}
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
