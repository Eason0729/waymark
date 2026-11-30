use super::*;
use crate::management::{
    AssignedTunnel, Core, CoreConfig, CoreOptions, authentication::EncryptionKey,
};
use crate::proxy::{
    ApplicationInstance, ApplicationSource, Authorization, ProxyConfig, Service, ServiceRoute,
    forwarding_tests::Upstream,
};
use crate::rate_limit::RateLimiter;
use axum::{
    Router,
    body::Body,
    extract::{FromRequestParts, ws::WebSocketUpgrade},
    response::IntoResponse,
    routing::any,
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use http::StatusCode;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, oneshot};

struct Fixture {
    core: Core,
    client: Option<ProxyRunner>,
    proxy: Proxy,
    _source: ApplicationSource,
    upstream: Upstream,
    /// Lets the upstream `/chat` response send its second event.
    second_chat_event: Arc<Notify>,
}
impl Fixture {
    async fn new(tunnel: Option<AssignedTunnel>) -> Self {
        Self::with_limiter(tunnel, RateLimiter::default()).await
    }
    async fn with_limiter(tunnel: Option<AssignedTunnel>, limiter: RateLimiter) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (core, _) = Core::start(CoreOptions::new(
            CoreConfig {
                zone: "example.test".into(),
                hostname: "login.example.test".into(),
            },
            EncryptionKey::new([0; 32]),
        ))
        .await
        .unwrap();
        let access_token = core.bootstrap_local("client", tunnel).await.unwrap();
        let second_chat_event = Arc::new(Notify::new());
        let upstream = Upstream::start(
            Router::new()
                .fallback(any(|request: http::Request<Body>| async move {
                    if request.uri().path() == "/socket" {
                        let (mut parts, _) = request.into_parts();
                        let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &())
                            .await
                            .unwrap();
                        return upgrade.on_upgrade(|mut socket| async move {
                            while let Some(Ok(message)) = socket.recv().await {
                                if socket.send(message).await.is_err() {
                                    break;
                                }
                            }
                        });
                    }
                    if request.uri().path() == "/chat" {
                        // Model output: one event now, the next when the test releases it.
                        let second = request.extensions().get::<Arc<Notify>>().unwrap().clone();
                        let events = stream::once(async {
                            Ok::<_, std::convert::Infallible>(Bytes::from_static(b"data: one\n\n"))
                        })
                        .chain(stream::once(async move {
                            second.notified().await;
                            Ok(Bytes::from_static(b"data: two\n\n"))
                        }));
                        return (
                            [(http::header::CONTENT_TYPE, "text/event-stream")],
                            Body::from_stream(events),
                        )
                            .into_response();
                    }
                    if request.uri().path() == "/upload" {
                        let received = axum::body::to_bytes(request.into_body(), usize::MAX)
                            .await
                            .unwrap();
                        Body::from(received.len().to_string()).into_response()
                    } else if request.uri().path() == "/events" {
                        Body::from_stream(
                            stream::once(async {
                                Ok::<_, std::convert::Infallible>(Bytes::from_static(b"first\n"))
                            })
                            .chain(stream::pending()),
                        )
                        .into_response()
                    } else {
                        Body::from(format!(
                            "{}|{}",
                            request.headers()["host"].to_str().unwrap(),
                            request.uri().path_and_query().unwrap()
                        ))
                        .into_response()
                    }
                }))
                .layer(axum::Extension(second_chat_event.clone())),
        )
        .await;
        let (client, proxy, mut source) = ProxyRunner::new(
            core.in_process_client(access_token),
            limiter,
            ProxyConfig {
                management_hostname: "login.example.test".into(),
            },
        )
        .unwrap();
        source
            .replace_instances(vec![ApplicationInstance {
                instance_id: "app".into(),
                services: vec![Service {
                    label: "app".into(),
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
            second_chat_event,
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
fn tunnel(token: &str) -> Option<AssignedTunnel> {
    Some(AssignedTunnel {
        id: "assigned-tunnel".into(),
        token: token.into(),
    })
}
fn address(service: &str) -> std::net::SocketAddr {
    service.strip_prefix("http://").unwrap().parse().unwrap()
}

#[tokio::test]
async fn a_lost_add_route_reply_reconnects_and_adds_the_label_again() {
    use tower::{ServiceExt, util::BoxCloneSyncService};

    let mut f = Fixture::new(tunnel("connector-only")).await;
    let mut client = f.client.take().unwrap();
    let local = f.core.bootstrap_local("client", None).await.unwrap();
    let server = f.core.in_process_server(local);
    let once = Arc::new(AtomicBool::new(true));
    let adds = Arc::new(AtomicUsize::new(0));
    let counted = adds.clone();
    let service = tower::service_fn(move |request: http::Request<tonic::body::Body>| {
        let server = server.clone();
        let once = once.clone();
        let counted = counted.clone();
        async move {
            let add = request.uri().path() == "/waymark.interconnect.v1.Interconnect/AddRoute";
            if add {
                counted.fetch_add(1, Ordering::SeqCst);
            }
            let response = server.oneshot(request).await.unwrap();
            if add && once.swap(false, Ordering::SeqCst) {
                return Err(tonic::Status::unavailable("reply_lost"));
            }
            Ok(response)
        }
    });
    client.connector =
        crate::interconnect::RpcClient::new(BoxCloneSyncService::new(service)).into();
    let stop = CancellationToken::new();
    let running = tokio::spawn(client.run(stop.clone()));
    f.ready().await;
    assert_eq!(adds.load(Ordering::SeqCst), 2);
    let forwarding = f.proxy.inner.routing.read().unwrap().forwarding.clone();
    assert_eq!(
        forwarding.keys().collect::<Vec<_>>(),
        [&("app".to_owned(), "/".to_owned())]
    );
    stop.cancel();
    running.await.unwrap().unwrap();
    f.shutdown().await;
}

#[tokio::test]
async fn observation_loss_cancels_a_pending_route() {
    use tower::{ServiceExt, util::BoxCloneSyncService};

    let mut f = Fixture::new(tunnel("connector-only")).await;
    let mut client = f.client.take().unwrap();
    let local = f.core.bootstrap_local("client", None).await.unwrap();
    let server = f.core.in_process_server(local);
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
            Ok(server.oneshot(request).await.unwrap())
        }
    });
    client.connector =
        crate::interconnect::RpcClient::new(BoxCloneSyncService::new(service)).into();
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
    let config = crate::rate_limit::RateLimitConfig {
        unauthenticated: crate::rate_limit::Budget {
            amount: 1,
            window: Duration::from_secs(3600),
            burst: 1,
        },
        ..Default::default()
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

/// A stalled upload must not hold back other requests from the same IP.
#[tokio::test]
async fn a_stalled_upload_completes_while_other_requests_from_the_ip_proceed() {
    const CHUNK: usize = 16 * 1024;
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
    let http = reqwest::Client::new();
    let send = |method, path: &str, body: reqwest::Body| {
        http.request(method, format!("{service}{path}"))
            .header("host", "app.example.test")
            .header("cf-connecting-ip", "192.0.2.1")
            .body(body)
            .send()
    };
    let (chunks, receiver) = tokio::sync::mpsc::channel(1);
    let body = tokio_stream::wrappers::ReceiverStream::new(receiver);
    let upload = tokio::spawn(send(
        http::Method::POST,
        "/upload",
        reqwest::Body::wrap_stream(body),
    ));
    chunks
        .send(Ok::<_, std::io::Error>(Bytes::from(vec![0; CHUNK])))
        .await
        .unwrap();
    let page = send(http::Method::GET, "/", reqwest::Body::from(""))
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let small = send(http::Method::POST, "/upload", reqwest::Body::from("x"))
        .await
        .unwrap();
    assert_eq!(small.text().await.unwrap(), "1");
    assert!(
        !upload.is_finished(),
        "requests waited for the whole upload"
    );
    chunks.send(Ok(Bytes::from(vec![0; CHUNK]))).await.unwrap();
    drop(chunks);
    let upload = upload.await.unwrap().unwrap();
    assert_eq!(upload.status(), StatusCode::OK);
    assert_eq!(upload.text().await.unwrap(), (2 * CHUNK).to_string());
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(3), running)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    f.shutdown().await;
}
/// Start the public listener with a connector that only waits for cancellation.
async fn listen(
    f: &mut Fixture,
) -> (
    String,
    CancellationToken,
    tokio::task::JoinHandle<Result<(), OperationError>>,
) {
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
    (service, stop, running)
}
/// A chat UI shows model output as it is generated, so each event must arrive on its own.
#[tokio::test]
async fn event_streams_reach_the_client_event_by_event_and_unbuffered_by_cloudflare() {
    let mut f = Fixture::new(tunnel("connector-only")).await;
    let (service, stop, running) = listen(&mut f).await;
    let mut events = reqwest::Client::new()
        .get(format!("{service}/chat"))
        .header("host", "app.example.test")
        .header("cf-connecting-ip", "192.0.2.1")
        .send()
        .await
        .unwrap();
    // cloudflared flushes every write of a response without a length.
    assert!(!events.headers().contains_key("content-length"));
    // Cloudflare does not compress, and so does not hold back, a no-transform response.
    assert_eq!(events.headers()["cache-control"], "no-transform");
    // The upstream holds the second event, so a buffered response would never deliver the first.
    let first = tokio::time::timeout(Duration::from_secs(3), events.chunk())
        .await
        .expect("the first event arrives before the response completes");
    assert_eq!(first.unwrap().unwrap(), "data: one\n\n");
    f.second_chat_event.notify_one();
    assert_eq!(events.chunk().await.unwrap().unwrap(), "data: two\n\n");
    assert!(events.chunk().await.unwrap().is_none());
    stop.cancel();
    running.await.unwrap().unwrap();
    f.shutdown().await;
}
#[tokio::test]
async fn websocket_messages_pass_through_the_public_listener() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
    let mut f = Fixture::new(tunnel("connector-only")).await;
    let (service, stop, running) = listen(&mut f).await;
    let mut request = format!("{}/socket", service.replace("http://", "ws://"))
        .into_client_request()
        .unwrap();
    for (name, value) in [
        ("host", "app.example.test"),
        ("cf-connecting-ip", "192.0.2.1"),
    ] {
        request
            .headers_mut()
            .insert(name, http::HeaderValue::from_static(value));
    }
    let (mut socket, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    for text in ["hello", "again"] {
        socket.send(Message::Text(text.into())).await.unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(1), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(echoed.into_text().unwrap(), text);
    }
    socket.close(None).await.unwrap();
    stop.cancel();
    running.await.unwrap().unwrap();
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
    assert_eq!(error.code, ErrorCode::FailedPrecondition);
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
