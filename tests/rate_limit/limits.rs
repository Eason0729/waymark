use std::{net::IpAddr, time::Duration};
use waymark::rate_limit::{Budget, RateLimitConfig, RateLimiter, SsoLimiter, Traffic};
fn budget(amount: u64, burst: u64) -> Budget {
    Budget {
        amount,
        window: Duration::from_secs(1),
        burst,
    }
}
fn config() -> RateLimitConfig {
    RateLimitConfig {
        global: budget(10, 20),
        authenticated: budget(10, 20),
        unauthenticated: budget(1, 2),
    }
}
fn ip(n: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, n])
}
#[tokio::test(start_paused = true)]
async fn burst_is_finite_and_refills_continuously_across_window_boundaries() {
    let limiter = RateLimiter::new(config());
    for _ in 0..2 {
        limiter
            .request(ip(1))
            .unwrap()
            .classify(Traffic::Unauthenticated)
            .unwrap();
    }
    assert!(
        limiter
            .request(ip(1))
            .unwrap()
            .classify(Traffic::Unauthenticated)
            .is_err()
    );
    tokio::time::advance(Duration::from_millis(999)).await;
    assert!(
        limiter
            .request(ip(1))
            .unwrap()
            .classify(Traffic::Unauthenticated)
            .is_err()
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Unauthenticated)
        .unwrap();
    assert!(
        limiter
            .request(ip(1))
            .unwrap()
            .classify(Traffic::Unauthenticated)
            .is_err()
    );
}
#[tokio::test(start_paused = true)]
async fn authenticated_and_anonymous_requests_share_the_ip_total_and_global_total() {
    let mut c = config();
    c.authenticated = budget(1, 2);
    c.unauthenticated = budget(1, 2);
    c.global = budget(1, 3);
    let limiter = RateLimiter::new(c);
    limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Unauthenticated)
        .unwrap();
    assert!(limiter.request(ip(1)).is_err());
    limiter
        .request(ip(2))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    assert!(limiter.request(ip(3)).is_err());
}
#[tokio::test(start_paused = true)]
async fn sso_uses_its_own_minute_budget_before_password_work() {
    let minute = |amount| Budget {
        amount,
        window: Duration::from_secs(60),
        burst: amount,
    };
    let limiter = SsoLimiter::new(minute(4), minute(2));
    limiter.request(ip(1)).unwrap();
    limiter.request(ip(1)).unwrap();
    assert!(limiter.request(ip(1)).is_err());
    limiter.request(ip(2)).unwrap();
    limiter.request(ip(2)).unwrap();
    assert!(limiter.request(ip(3)).is_err());
    tokio::time::advance(Duration::from_secs(30)).await;
    limiter.request(ip(1)).unwrap();
    assert!(limiter.request(ip(1)).is_err());
}
#[test]
fn forwarded_ip_is_only_trusted_on_a_tunnel_connection() {
    let mut request = http::Request::builder()
        .header("cf-connecting-ip", "203.0.113.9")
        .body(())
        .unwrap();
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
    ));
    assert_eq!(waymark::rate_limit::client_ip(&request), Some(ip(1)));
    request
        .extensions_mut()
        .insert(waymark::rate_limit::TunnelRequest {
            peer: "127.0.0.1:1234".parse().unwrap(),
        });
    assert_eq!(
        waymark::rate_limit::client_ip(&request),
        Some("203.0.113.9".parse().unwrap())
    );
}
