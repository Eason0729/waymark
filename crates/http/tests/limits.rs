#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
use std::{net::IpAddr, time::Duration};
use waymark_http::{Budget, Limits, RateLimitConfig, RateLimiter};
fn budget(amount: u64, burst: u64) -> Budget {
    Budget {
        amount,
        window: Duration::from_secs(1),
        burst,
    }
}
fn config() -> RateLimitConfig {
    let pair = Limits {
        requests: budget(10, 20),
        upload: budget(10, 20),
    };
    RateLimitConfig {
        global: pair,
        authenticated: pair,
        unauthenticated: Limits {
            requests: budget(1, 2),
            upload: budget(1, 2),
        },
        sso_global: Budget {
            amount: 4,
            window: Duration::from_secs(60),
            burst: 4,
        },
        sso_ip: Budget {
            amount: 2,
            window: Duration::from_secs(60),
            burst: 2,
        },
    }
}
fn ip(n: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, n])
}
#[tokio::test(start_paused = true)]
async fn burst_is_finite_and_refills_continuously_across_window_boundaries() {
    let limiter = RateLimiter::new(config());
    for _ in 0..2 {
        limiter.request(ip(1)).unwrap().classify(false).unwrap();
    }
    assert!(limiter.request(ip(1)).unwrap().classify(false).is_err());
    tokio::time::advance(Duration::from_millis(999)).await;
    assert!(limiter.request(ip(1)).unwrap().classify(false).is_err());
    tokio::time::advance(Duration::from_millis(1)).await;
    limiter.request(ip(1)).unwrap().classify(false).unwrap();
    assert!(limiter.request(ip(1)).unwrap().classify(false).is_err());
}
#[tokio::test(start_paused = true)]
async fn authenticated_and_anonymous_requests_share_the_ip_total_and_global_total() {
    let mut c = config();
    c.authenticated.requests = budget(1, 2);
    c.unauthenticated.requests = budget(1, 2);
    c.global.requests = budget(1, 3);
    let limiter = RateLimiter::new(c);
    limiter.request(ip(1)).unwrap().classify(true).unwrap();
    limiter.request(ip(1)).unwrap().classify(false).unwrap();
    assert!(limiter.request(ip(1)).is_err());
    limiter.request(ip(2)).unwrap().classify(true).unwrap();
    assert!(limiter.request(ip(3)).is_err());
}
#[tokio::test(start_paused = true)]
async fn sso_uses_its_own_minute_budget_before_password_work() {
    let limiter = RateLimiter::new(config());
    limiter.sso(ip(1)).unwrap();
    limiter.sso(ip(1)).unwrap();
    assert!(limiter.sso(ip(1)).is_err());
    limiter.sso(ip(2)).unwrap();
    limiter.sso(ip(2)).unwrap();
    assert!(limiter.sso(ip(3)).is_err());
    tokio::time::advance(Duration::from_secs(30)).await;
    limiter.sso(ip(1)).unwrap();
    assert!(limiter.sso(ip(1)).is_err());
}
#[tokio::test]
async fn upload_is_charged_as_streamed_and_keeps_its_budget_after_upgrade() {
    use http_body_util::BodyExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let limiter = RateLimiter::new(config());
    let mut upload = limiter.request(ip(1)).unwrap();
    upload.classify(false).unwrap();
    let stream = futures_util::stream::iter([
        Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"a")),
        Ok(axum::body::Bytes::from_static(b"b")),
    ])
    .chain(futures_util::stream::pending());
    use futures_util::StreamExt;
    let mut body = upload.body(axum::body::Body::from_stream(stream));
    assert_eq!(
        body.frame().await.unwrap().unwrap().into_data().unwrap(),
        "a"
    );
    assert_eq!(
        body.frame().await.unwrap().unwrap().into_data().unwrap(),
        "b"
    );
    let (mut sender, receiver) = tokio::io::duplex(16);
    sender.write_all(b"c").await.unwrap();
    let mut io = waymark_http::LimitedIo::new(receiver, upload.clone());
    assert!(io.read_u8().await.is_err());
    assert!(upload.rejection().is_some());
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
    assert_eq!(waymark_http::client_ip(&request), Some(ip(1)));
    request
        .extensions_mut()
        .insert(waymark_http::TunnelRequest {
            peer: "127.0.0.1:1234".parse().unwrap(),
        });
    assert_eq!(
        waymark_http::client_ip(&request),
        Some("203.0.113.9".parse().unwrap())
    );
}

#[tokio::test]
async fn upload_clones_use_the_current_authentication_classification() {
    let limiter = RateLimiter::new(config());
    let mut upload = limiter.request(ip(1)).unwrap();
    upload.classify(true).unwrap();
    let reader = upload.clone();
    reader.bytes(3).unwrap();
    upload.set_authenticated(false);
    assert!(reader.bytes(3).is_err());
}
