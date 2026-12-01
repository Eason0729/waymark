//! Request token buckets and the shared ingress/egress scheduling scope.
use crate::rate_limit::scheduling;
use axum::body::Body;
use http::{Response, StatusCode};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

#[derive(Clone, Copy)]
pub struct Budget {
    pub amount: u64,
    pub window: Duration,
    pub burst: u64,
}
/// Request budgets of one Core, Edge or Devkit process.
#[derive(Clone)]
pub struct RateLimitConfig {
    pub global: Budget,
    /// Per IP, every request; the budget of authenticated requests and public routes.
    pub authenticated: Budget,
    /// Per IP, requests that are neither authenticated nor on a public route; charged on top
    /// of `authenticated`.
    pub unauthenticated: Budget,
}
fn budget(amount: u64, seconds: u64, burst: u64) -> Budget {
    Budget {
        amount,
        window: Duration::from_secs(seconds),
        burst,
    }
}
/// Core and Edge.
impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            global: budget(512, 1, 1024),
            authenticated: budget(128, 1, 256),
            unauthenticated: budget(64, 1, 128),
        }
    }
}
impl RateLimitConfig {
    /// Devkit, which has no public routes.
    pub fn devkit() -> Self {
        Self {
            global: budget(256, 1, 512),
            authenticated: budget(256, 1, 512),
            unauthenticated: budget(64, 1, 128),
        }
    }
}
#[derive(Clone)]
struct TokenBucket {
    config: Budget,
    available: f64,
    refilled_at: Instant,
}
impl TokenBucket {
    fn new(config: Budget, now: Instant) -> Self {
        Self {
            config,
            available: config.burst as f64,
            refilled_at: now,
        }
    }
    fn refill(&mut self, now: Instant) {
        self.available = (self.available
            + now.duration_since(self.refilled_at).as_secs_f64() * self.config.amount as f64
                / self.config.window.as_secs_f64())
        .min(self.config.burst as f64);
        self.refilled_at = now;
    }
    fn delay(&mut self, amount: u64, now: Instant) -> Option<Duration> {
        self.refill(now);
        (self.available < (amount as f64)).then(|| self.refill_time(amount as f64 - self.available))
    }
    fn refill_time(&self, amount: f64) -> Duration {
        Duration::from_secs_f64(
            (amount * self.config.window.as_secs_f64() / self.config.amount as f64).max(0.001),
        )
    }
}
struct IpBuckets {
    /// Every request, charged before authentication against the authenticated budget.
    requests: TokenBucket,
    unauthenticated: TokenBucket,
    last_request_at: Instant,
}
impl IpBuckets {
    fn new(config: &RateLimitConfig, now: Instant) -> Self {
        Self {
            requests: TokenBucket::new(config.authenticated, now),
            unauthenticated: TokenBucket::new(config.unauthenticated, now),
            last_request_at: now,
        }
    }
}
struct RateLimitState {
    global: TokenBucket,
    ips: HashMap<IpAddr, IpBuckets>,
    last_cleanup: Instant,
}
struct SharedLimits {
    config: RateLimitConfig,
    state: Mutex<RateLimitState>,
    idle_timeout: Duration,
    ingress: scheduling::Scheduler,
    egress: scheduling::Scheduler,
}
#[derive(Clone)]
pub struct RateLimiter(Arc<SharedLimits>);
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
                http::header::RETRY_AFTER,
                self.retry_after.as_secs_f64().ceil().max(1.) as u64,
            )
            .body(Body::from("Too many requests"))
            .expect("fixed response")
    }
}
fn charge(
    buckets: &mut [&mut TokenBucket],
    amount: u64,
    now: Instant,
) -> Result<(), RateLimitError> {
    let delay = buckets
        .iter_mut()
        .filter_map(|bucket| bucket.delay(amount, now))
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
        let budgets = [config.global, config.authenticated, config.unauthenticated];
        budgets.iter().for_each(assert_positive);
        let idle_timeout = budgets
            .into_iter()
            .map(|budget| {
                Duration::from_secs_f64(
                    budget.window.as_secs_f64() * budget.burst as f64 / budget.amount as f64,
                )
            })
            .max()
            .expect("budgets")
            + Duration::from_secs(120);
        let now = Instant::now();
        Self(Arc::new(SharedLimits {
            idle_timeout,
            ingress: scheduling::Scheduler::default(),
            egress: scheduling::Scheduler::default(),
            state: Mutex::new(RateLimitState {
                global: TokenBucket::new(config.global, now),
                ips: HashMap::new(),
                last_cleanup: now,
            }),
            config,
        }))
    }
    fn prune_idle(&self, state: &mut RateLimitState, now: Instant) {
        if now.duration_since(state.last_cleanup) > Duration::from_secs(120) {
            state.ips.retain(|_, buckets| {
                now.duration_since(buckets.last_request_at) < self.0.idle_timeout
            });
            state.last_cleanup = now;
        }
    }
    /// Charges global and shared IP request budgets before authentication work.
    pub fn request(&self, ip: IpAddr) -> Result<UnclassifiedPermit, RateLimitError> {
        let now = Instant::now();
        let mut state = self.0.state.lock().expect("rate limits");
        self.prune_idle(&mut state, now);
        // A new IP cannot allocate state when the global budget is exhausted.
        if let Some(retry_after) = state.global.delay(1, now) {
            return Err(RateLimitError { retry_after });
        }
        let RateLimitState { global, ips, .. } = &mut *state;
        let entry = ips
            .entry(ip)
            .or_insert_with(|| IpBuckets::new(&self.0.config, now));
        entry.last_request_at = now;
        charge(&mut [global, &mut entry.requests], 1, now)?;
        Ok(UnclassifiedPermit(RequestPermit {
            limiter: self.clone(),
            ip,
        }))
    }
}
fn assert_positive(budget: &Budget) {
    assert!(
        budget.amount > 0 && budget.burst > 0 && !budget.window.is_zero(),
        "rate budgets must be positive"
    );
}

/// Limits requests that create a pending authentication record: sign-in, installation
/// requests and OAuth authorization, from all addresses together and from one IP address.
#[derive(Clone)]
pub struct SsoLimiter(Arc<Mutex<SsoState>>);
struct SsoState {
    ip_budget: Budget,
    global: TokenBucket,
    ips: HashMap<IpAddr, TokenBucket>,
    last_cleanup: Instant,
}
impl Default for SsoLimiter {
    fn default() -> Self {
        Self::new(budget(40, 60, 40), budget(20, 60, 20))
    }
}
impl SsoLimiter {
    pub fn new(global: Budget, ip: Budget) -> Self {
        [global, ip].iter().for_each(assert_positive);
        let now = Instant::now();
        Self(Arc::new(Mutex::new(SsoState {
            ip_budget: ip,
            global: TokenBucket::new(global, now),
            ips: HashMap::new(),
            last_cleanup: now,
        })))
    }
    /// Charge one request against both budgets.
    pub fn request(&self, ip: IpAddr) -> Result<(), RateLimitError> {
        let now = Instant::now();
        let mut state = self.0.lock().expect("rate limits");
        let state = &mut *state;
        // An address whose bucket is full again needs no state.
        if now.duration_since(state.last_cleanup) > Duration::from_secs(120) {
            state.ips.retain(|_, bucket| {
                bucket.refill(now);
                bucket.available < bucket.config.burst as f64
            });
            state.last_cleanup = now;
        }
        // A new IP cannot allocate state when the global budget is exhausted.
        if let Some(retry_after) = state.global.delay(1, now) {
            return Err(RateLimitError { retry_after });
        }
        let ip_budget = state.ip_budget;
        let bucket = state
            .ips
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(ip_budget, now));
        charge(&mut [&mut state.global, bucket], 1, now)
    }
}
/// How a request counts against the per-IP budgets, once known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Traffic {
    Authenticated,
    PublicRoute,
    Unauthenticated,
}
/// An admitted request that has not yet been counted by [`Traffic`].
#[must_use = "classify the request before answering it"]
pub struct UnclassifiedPermit(RequestPermit);
impl UnclassifiedPermit {
    /// Charge once after authentication, before invoking the handler or upstream.
    /// [`RateLimiter::request`] already charged authenticated and public-route requests.
    pub fn classify(self, traffic: Traffic) -> Result<RequestPermit, RateLimitError> {
        if traffic == Traffic::Unauthenticated {
            let limiter = &self.0.limiter.0;
            let now = Instant::now();
            let mut state = limiter.state.lock().expect("rate limits");
            let buckets = state
                .ips
                .entry(self.0.ip)
                .or_insert_with(|| IpBuckets::new(&limiter.config, now));
            buckets.last_request_at = now;
            charge(&mut [&mut buckets.unauthenticated], 1, now)?;
        }
        Ok(self.0)
    }
}
/// A classified request's IP, reused to schedule its HTTP bodies and upgraded stream.
#[derive(Clone)]
pub struct RequestPermit {
    limiter: RateLimiter,
    ip: IpAddr,
}
impl RequestPermit {
    pub(crate) fn ingress(&self) -> scheduling::Stream {
        self.limiter.0.ingress.stream(self.ip)
    }
    pub(crate) fn egress(&self) -> scheduling::Stream {
        self.limiter.0.egress.stream(self.ip)
    }
}
