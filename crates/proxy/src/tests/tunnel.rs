use super::*;
use crate::{
    ApplicationInstance, ApplicationSource, Authorization, ProxyConfig, Service, ServiceRoute,
    forwarding_tests::Upstream,
};
use axum::{Router, body::Body, routing::any};
use bytes::Bytes;
use futures_util::stream;
use http::StatusCode;
use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};
use tokio::sync::oneshot;
use waymark_management::{Core, CoreConfig};

struct Fixture {
    core: Core,
    client: Option<InterconnectClient>,
    proxy: Proxy,
    _source: ApplicationSource,
    upstream: Upstream,
}
impl Fixture {
    async fn new(tunnel: Option<Tunnel>) -> Self {
        Self::with_limiter(tunnel, RateLimiter::default()).await
    }
    async fn with_limiter(tunnel: Option<Tunnel>, limiter: RateLimiter) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let core = Core::in_memory(CoreConfig {
            zone: "example.test".into(),
            hostname: "login.example.test".into(),
        })
        .await
        .unwrap();
        let access_token = core.bootstrap_local("client", tunnel).await.unwrap();
        let upstream = Upstream::start(Router::new().fallback(any(
            |request: http::Request<Body>| async move {
                if request.uri().path() == "/events" {
                    Body::from_stream(
                        stream::once(async {
                            Ok::<_, std::convert::Infallible>(Bytes::from_static(b"first\n"))
                        })
                        .chain(stream::pending()),
                    )
                } else {
                    Body::from(format!(
                        "{}|{}",
                        request.headers()["host"].to_str().unwrap(),
                        request.uri().path_and_query().unwrap()
                    ))
                }
            },
        )))
        .await;
        let (client, proxy, mut source) = InterconnectClient::new(
            waymark_interconnect::in_process(core.clone()),
            access_token,
            limiter,
            ProxyConfig {
                core_hostname: "login.example.test".into(),
            },
        )
        .unwrap();
        source
            .replace_instances(vec![ApplicationInstance {
                instance_id: "app".into(),
                services: vec![Service {
                    hostname: "app.example.test".into(),
                    routes: vec![ServiceRoute {
                        path: "/".into(),
                        authorization: Authorization::Public,
                    }],
                    backend: upstream.backend(),
                }],
            }])
            .unwrap();
        Self {
            core,
            client: Some(client),
            proxy,
            _source: source,
            upstream,
        }
    }
    async fn ready(&self) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if self.proxy.inner.authentication.connection().connected
                    && !self
                        .proxy
                        .inner
                        .routing
                        .read()
                        .unwrap()
                        .forwarding
                        .is_empty()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    async fn shutdown(self) {
        assert!(self.proxy.inner.routing.read().unwrap().stopped);
        self.core.shutdown().await.unwrap();
        self.upstream.shutdown().await;
    }
}
fn tunnel(token: &str) -> Option<Tunnel> {
    Some(Tunnel {
        id: "assigned-tunnel".into(),
        token: token.into(),
    })
}
fn address(service: &str) -> std::net::SocketAddr {
    service.strip_prefix("http://").unwrap().parse().unwrap()
}

#[tokio::test]
async fn lost_mutation_replies_and_client_restarts_recover_from_core_state() {
    use tower::{ServiceExt, util::BoxCloneSyncService};

    for operation in ["AddRoute", "UpdateRoute"] {
        let mut f = Fixture::new(tunnel("connector-only")).await;
        let mut inventory: Vec<_> = f
            ._source
            .0
            .routing
            .read()
            .unwrap()
            .instances
            .as_ref()
            .unwrap()
            .values()
            .cloned()
            .collect();
        let mut client = f.client.take().unwrap();
        let server = waymark_protocol::interconnect_server::InterconnectServer::new(f.core.clone());
        let once = Arc::new(AtomicBool::new(true));
        let creates = Arc::new(AtomicUsize::new(0));
        let counted = creates.clone();
        let lost = CancellationToken::new();
        let failed = lost.clone();
        let service = tower::service_fn(move |request: http::Request<tonic::body::Body>| {
            let server = server.clone();
            let once = once.clone();
            let lost = lost.clone();
            let counted = counted.clone();
            async move {
                let path = request.uri().path();
                if path == "/waymark.interconnect.v1.Interconnect/AddRoute" {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
                let discard = path == format!("/waymark.interconnect.v1.Interconnect/{operation}")
                    && once.swap(false, Ordering::SeqCst);
                let response = server.oneshot(request).await.unwrap();
                if discard {
                    lost.cancel();
                    return Err(tonic::Status::unavailable("reply_lost"));
                }
                Ok(response)
            }
        });
        client.service =
            waymark_interconnect::InterconnectClient::new(BoxCloneSyncService::new(service));
        let stop = CancellationToken::new();
        let running = tokio::spawn(client.run(stop.clone()));
        let path = if operation == "UpdateRoute" {
            f.ready().await;
            inventory[0].services[0].routes[0].path = "/tools".into();
            f._source.replace_instances(inventory.clone()).unwrap();
            "/tools"
        } else {
            "/"
        };
        tokio::time::timeout(Duration::from_secs(3), failed.cancelled())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let connection = f.proxy.inner.authentication.connection();
                if connection.connected
                    && connection.id >= 2
                    && f.proxy
                        .inner
                        .routing
                        .read()
                        .unwrap()
                        .forwarding
                        .contains_key(&("app.example.test".into(), path.into()))
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(creates.load(Ordering::SeqCst), 1);
        let id = f
            .proxy
            .inner
            .routing
            .read()
            .unwrap()
            .forwarding
            .values()
            .next()
            .unwrap()
            .registration
            .id
            .clone();
        stop.cancel();
        running.await.unwrap().unwrap();

        let access_token = f.core.bootstrap_local("restart", None).await.unwrap();
        let (client, proxy, mut source) = InterconnectClient::new(
            waymark_interconnect::in_process(f.core.clone()),
            access_token,
            f.core.rate_limiter(),
            ProxyConfig {
                core_hostname: "login.example.test".into(),
            },
        )
        .unwrap();
        source.replace_instances(inventory).unwrap();
        f.proxy = proxy;
        f._source = source;
        let stop = CancellationToken::new();
        let running = tokio::spawn(client.run(stop.clone()));
        f.ready().await;
        let forwarding = f.proxy.inner.routing.read().unwrap().forwarding.clone();
        assert_eq!(forwarding.len(), 1);
        let route = &forwarding.values().next().unwrap().registration;
        assert_eq!(route.id, id);
        assert_eq!(route.paths, [path]);
        stop.cancel();
        running.await.unwrap().unwrap();
        f.shutdown().await;
    }
}

#[tokio::test]
async fn observation_loss_cancels_a_pending_registration() {
    use tower::{ServiceExt, util::BoxCloneSyncService};

    let mut f = Fixture::new(tunnel("connector-only")).await;
    let mut client = f.client.take().unwrap();
    let server = waymark_protocol::interconnect_server::InterconnectServer::new(f.core.clone());
    let (entered, mut requests) = tokio::sync::mpsc::channel(1);
    let dropped = CancellationToken::new();
    let cancelled = dropped.clone();
    let service = tower::service_fn(move |request: http::Request<tonic::body::Body>| {
        let server = server.clone();
        let entered = entered.clone();
        let dropped = dropped.clone();
        async move {
            if request.uri().path() == "/waymark.interconnect.v1.Interconnect/AddRoute" {
                let _guard = dropped.drop_guard();
                entered.send(()).await.unwrap();
                std::future::pending::<()>().await;
            }
            server
                .oneshot(request)
                .await
                .map_err(|never| match never {})
        }
    });
    client.service =
        waymark_interconnect::InterconnectClient::new(BoxCloneSyncService::new(service));
    let stop = CancellationToken::new();
    let running = tokio::spawn(client.run(stop.clone()));
    tokio::time::timeout(Duration::from_secs(3), requests.recv())
        .await
        .unwrap()
        .unwrap();
    f._source.invalidate();
    tokio::time::timeout(Duration::from_secs(1), cancelled.cancelled())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while f.proxy.inner.authentication.connection().connected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    stop.cancel();
    running.await.unwrap().unwrap();
    f.shutdown().await;
}

#[tokio::test]
async fn tunnel_requests_charge_the_cloudflare_client_ip_instead_of_the_connector_ip() {
    let mut config = crate::RateLimitConfig::default();
    config.unauthenticated.requests = waymark_http::Budget {
        amount: 1,
        window: Duration::from_secs(3600),
        burst: 1,
    };
    let mut f = Fixture::with_limiter(tunnel("connector-only"), RateLimiter::new(config)).await;
    let client = f.client.take().unwrap();
    let stop = CancellationToken::new();
    let (started, ready) = oneshot::channel();
    let running = tokio::spawn(
        client.run_with_connector(stop.clone(), move |config, cancel| {
            started.send(config.service).unwrap();
            let cancel = cancel.clone();
            Ok(Box::pin(async move {
                cancel.cancelled().await;
                Ok(())
            }))
        }),
    );
    let service = ready.await.unwrap();
    f.ready().await;
    let http = reqwest::Client::new();
    for (ip, status) in [
        ("192.0.2.1", StatusCode::OK),
        ("192.0.2.1", StatusCode::TOO_MANY_REQUESTS),
        ("192.0.2.2", StatusCode::OK),
    ] {
        let response = http
            .get(format!("{service}/"))
            .header("host", "app.example.test")
            .header("cf-connecting-ip", ip)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(3), running)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    f.shutdown().await;
}

#[tokio::test]
async fn assigned_token_starts_the_proxy_and_cancellation_closes_streams_and_connector() {
    let mut f = Fixture::new(tunnel("connector-only")).await;
    let client = f.client.take().unwrap();
    let stop = CancellationToken::new();
    let cancelled = stop.clone();
    let (started, ready) = oneshot::channel();
    let finished = Arc::new(AtomicBool::new(false));
    let completed = finished.clone();
    let running = tokio::spawn(client.run_with_connector(cancelled, move |config, cancel| {
        assert_eq!(config.token, "connector-only");
        assert!(address(&config.service).ip().is_loopback());
        started.send(config.service).unwrap();
        let cancel = cancel.clone();
        Ok(Box::pin(async move {
            cancel.cancelled().await;
            completed.store(true, Ordering::SeqCst);
            Ok(())
        }))
    }));
    let service = ready.await.unwrap();
    f.ready().await;
    let http = reqwest::Client::new();
    let response = http
        .post(format!("{service}/arbitrary/path?query=1"))
        .header("host", "app.example.test")
        .header("cf-connecting-ip", "192.0.2.1")
        .body("upload")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.text().await.unwrap(),
        "app.example.test|/arbitrary/path?query=1"
    );
    let mut events = http
        .get(format!("{service}/events"))
        .header("host", "app.example.test")
        .send()
        .await
        .unwrap();
    assert_eq!(events.chunk().await.unwrap().unwrap(), "first\n");
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(3), running)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(finished.load(Ordering::SeqCst));
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), events.chunk())
            .await
            .unwrap(),
        Ok(None) | Err(_)
    ));
    assert!(
        tokio::net::TcpStream::connect(address(&service))
            .await
            .is_err()
    );
    f.shutdown().await;
}

#[tokio::test]
async fn an_interconnect_reconnect_keeps_the_existing_connector_and_public_listener() {
    let mut f = Fixture::new(tunnel("connector-only")).await;
    let client = f.client.take().unwrap();
    let stop = CancellationToken::new();
    let (started, ready) = oneshot::channel();
    let running = tokio::spawn(
        client.run_with_connector(stop.clone(), move |config, cancel| {
            started.send(config.service).unwrap();
            let cancel = cancel.clone();
            Ok(Box::pin(async move {
                cancel.cancelled().await;
                Ok(())
            }))
        }),
    );
    let service = ready.await.unwrap();
    f.ready().await;
    f.proxy
        .inner
        .routing
        .read()
        .unwrap()
        .session_cancel
        .as_ref()
        .unwrap()
        .cancel();
    tokio::time::timeout(Duration::from_secs(1), async {
        while f.proxy.inner.authentication.connection().connected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let response = reqwest::Client::new()
        .get(format!("{service}/during-gap"))
        .header("host", "app.example.test")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    f.ready().await;
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(3), running)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    f.shutdown().await;
}

#[tokio::test]
async fn missing_tunnel_credentials_cannot_start_a_connector() {
    let mut f = Fixture::new(None).await;
    let client = f.client.take().unwrap();
    let error = client
        .run_with_connector(CancellationToken::new(), |_, _| {
            panic!("connector started without GetTunnel credentials")
        })
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unavailable);
    f.shutdown().await;
}

#[tokio::test]
async fn connector_failure_stops_the_listener_and_interconnect_session() {
    let mut f = Fixture::new(tunnel("connector-only")).await;
    let client = f.client.take().unwrap();
    let (started, ready) = oneshot::channel();
    let (fail, failed) = oneshot::channel();
    let running = tokio::spawn(client.run_with_connector(
        CancellationToken::new(),
        move |config, _| {
            started.send(config.service).unwrap();
            Ok(Box::pin(async move {
                failed.await.unwrap();
                Err(cloudflared::ConnectorError::Failed(
                    cloudflared::ConnectorFailureStage::Tunnel,
                ))
            }))
        },
    ));
    let service = ready.await.unwrap();
    f.ready().await;
    fail.send(()).unwrap();
    let error = tokio::time::timeout(Duration::from_secs(3), running)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unavailable);
    assert!(
        tokio::net::TcpStream::connect(address(&service))
            .await
            .is_err()
    );
    f.shutdown().await;
}

#[tokio::test]
async fn malformed_returned_token_is_rejected_by_the_embedded_connector_before_network_start() {
    let mut f = Fixture::new(tunnel("invalid")).await;
    let client = f.client.take().unwrap();
    let error = client
        .run_with_tunnel(CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unavailable);
    assert!(error.reason.starts_with("tunnel_connector:"));
    f.shutdown().await;
}
