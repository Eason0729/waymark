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
#[test]
fn addresses_of_one_ipv6_64_share_a_limit() {
    for (address, limited) in [
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"),
        ("2001:db8:1:2:ffff::1", "2001:db8:1:2::"),
        ("2001:db8:1:3::1", "2001:db8:1:3::"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
    ] {
        let mut request = http::Request::new(());
        let peer = std::net::SocketAddr::new(address.parse().unwrap(), 1234);
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        assert_eq!(
            waymark::rate_limit::client_ip(&request),
            Some(limited.parse().unwrap()),
            "{address}"
        );
    }
}

/// Requests admitted from `ip` before the first refusal.
fn admitted(limiter: &RateLimiter, ip: IpAddr, traffic: Traffic) -> u64 {
    let mut count = 0;
    while limiter
        .request(ip)
        .and_then(|permit| permit.classify(traffic))
        .is_ok()
    {
        count += 1;
        assert!(count <= 10_000, "no limit applied");
    }
    count
}

/// Per-IP rows of the feature map's rate limit table: burst, then the refill of one second.
#[tokio::test(start_paused = true)]
async fn per_ip_budgets_match_the_feature_map() {
    use Traffic::*;
    let rows = [
        (
            "core/edge",
            RateLimitConfig::default(),
            Authenticated,
            256,
            128,
        ),
        (
            "core/edge",
            RateLimitConfig::default(),
            PublicRoute,
            256,
            128,
        ),
        (
            "core/edge",
            RateLimitConfig::default(),
            Unauthenticated,
            128,
            64,
        ),
        ("devkit", RateLimitConfig::devkit(), Authenticated, 512, 256),
        (
            "devkit",
            RateLimitConfig::devkit(),
            Unauthenticated,
            128,
            64,
        ),
    ];
    for (role, config, traffic, burst, rate) in rows {
        let limiter = RateLimiter::new(config);
        assert_eq!(
            admitted(&limiter, ip(1), traffic),
            burst,
            "{role} {traffic:?} burst"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            admitted(&limiter, ip(1), traffic),
            rate,
            "{role} {traffic:?} rate"
        );
    }
}

/// The global row: the IPs together, with each IP within its own budget.
#[tokio::test(start_paused = true)]
async fn the_global_budget_matches_the_feature_map() {
    let rows = [
        ("core/edge", RateLimitConfig::default(), 1024, 512, 256),
        ("devkit", RateLimitConfig::devkit(), 512, 256, 512),
    ];
    for (role, config, burst, rate, per_ip) in rows {
        let limiter = RateLimiter::new(config);
        let mut total = 0;
        for n in 1..=(burst / per_ip) as u8 {
            total += admitted(&limiter, ip(n), Traffic::Authenticated);
        }
        assert_eq!(total, burst, "{role} burst");
        assert!(
            limiter.request(ip(200)).is_err(),
            "{role} new IP after the burst"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        let mut total = 0;
        for n in 100..120 {
            total += admitted(&limiter, ip(n), Traffic::Authenticated);
        }
        assert_eq!(total, rate, "{role} rate");
    }
}

/// An IP's requests share one bucket whatever their class; unauthenticated ones also have
/// their own smaller bucket.
#[tokio::test(start_paused = true)]
async fn classes_from_one_ip_share_its_budget() {
    let limiter = RateLimiter::new(RateLimitConfig::default());
    assert_eq!(admitted(&limiter, ip(1), Traffic::Unauthenticated), 128);
    assert_eq!(admitted(&limiter, ip(1), Traffic::PublicRoute), 127);
    assert_eq!(admitted(&limiter, ip(1), Traffic::Authenticated), 0);
}
