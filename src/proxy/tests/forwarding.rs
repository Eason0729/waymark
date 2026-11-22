use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use crate::proxy::{BackendConnector, BackendIo, BackendRef};
use axum::{
    Router,
    body::Body,
    extract::ws::WebSocketUpgrade,
    response::IntoResponse,
    routing::{any, get},
};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use tokio::sync::{Mutex, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

pub(super) struct Upstream {
    backend: BackendRef,
    cancel: CancellationToken,
    tasks: tokio_util::task::TaskTracker,
}

struct TestConnector {
    router: Router,
    cancel: CancellationToken,
    tasks: tokio_util::task::TaskTracker,
}

impl BackendConnector for TestConnector {
    fn open(&self) -> futures_util::future::BoxFuture<'_, std::io::Result<Box<dyn BackendIo>>> {
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(16 * 1024);
            let router = self.router.clone();
            let stop = self.cancel.clone();
            self.tasks.spawn(async move {
                let service =
                    hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
                        router.clone().oneshot(request.map(Body::new))
                    });
                let connection = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(server), service)
                    .with_upgrades();
                tokio::select! {biased;_=stop.cancelled()=>(),_=connection=>()}
            });
            Ok(Box::new(client) as Box<dyn BackendIo>)
        })
    }
}

impl Upstream {
    pub(super) async fn start(router: Router) -> Self {
        let cancel = CancellationToken::new();
        let tasks = tokio_util::task::TaskTracker::new();
        let backend = BackendRef::new(TestConnector {
            router,
            cancel: cancel.clone(),
            tasks: tasks.clone(),
        });
        Self {
            backend,
            cancel,
            tasks,
        }
    }
    pub(super) fn backend(&self) -> BackendRef {
        self.backend.clone()
    }
    pub(super) async fn shutdown(self) {
        self.cancel.cancel();
        self.tasks.close();
        self.tasks.wait().await;
    }
}

struct Published {
    proxy: crate::proxy::Proxy,
    backend: BackendRef,
}
impl Published {
    async fn new(backend: BackendRef) -> Self {
        let (changed, _) = tokio::sync::watch::channel(0);
        let inner = Arc::new(crate::proxy::Inner {
            routing_changed: tokio::sync::watch::channel(0).0,
            routing: std::sync::RwLock::new(crate::proxy::RoutingTable::default()),
            tasks: tokio_util::task::TaskTracker::new(),
            instances_changed: changed,
            closed: CancellationToken::new(),
            limiter: crate::proxy::RateLimiter::default(),
            config: crate::proxy::ProxyConfig {
                management_hostname: "login.example.test".into(),
            },
            authentication: Arc::new(crate::proxy::authentication::AuthenticationCache::default()),
        });
        let proxy = crate::proxy::Proxy { inner };
        let result = Self { proxy, backend };
        result.install("/", crate::proxy::Authorization::Public);
        result
    }
    fn install(&self, path: &str, authorization: crate::proxy::Authorization) {
        self.proxy.inner.routing.write().unwrap().forwarding.insert(
            ("app".into(), path.into()),
            Arc::new(crate::proxy::forwarding::Forwarding::new(
                "app.example.test".into(),
                authorization,
                vec![("instance".into(), self.backend.clone())],
            )),
        );
    }
    async fn retire(&mut self) {
        let mut state = self.proxy.inner.routing.write().unwrap();
        for f in state.forwarding.values() {
            f.cancel.cancel();
        }
        state.forwarding.clear();
    }
    async fn shutdown(self) {
        self.proxy.inner.stop();
        self.proxy.inner.tasks.close();
        self.proxy.inner.tasks.wait().await;
    }
}
fn peer(mut request: Request<Body>) -> Request<Body> {
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:12345".parse::<std::net::SocketAddr>().unwrap(),
    ));
    request
}

fn request(path: &str) -> Request<Body> {
    peer(
        Request::builder()
            .uri(path)
            .header("host", "app.example.test")
            .body(Body::empty())
            .unwrap(),
    )
}

#[tokio::test]
async fn an_invalid_label_configuration_does_not_cancel_healthy_forwarding() {
    use crate::proxy::{
        ApplicationInstance, ApplicationSource, Authorization, Service, ServiceRoute,
    };

    let upstream = Upstream::start(Router::new().fallback(|| async { "ready" })).await;
    let publication = Published::new(upstream.backend()).await;
    let healthy = Service {
        label: "app".into(),
        routes: vec![ServiceRoute {
            path: "/".into(),
            authorization: Authorization::Public,
        }],
        backend: upstream.backend(),
    };
    let invalid = Service {
        label: "broken".into(),
        routes: vec![ServiceRoute {
            path: "//invalid".into(),
            authorization: Authorization::Public,
        }],
        backend: upstream.backend(),
    };
    let mut source = ApplicationSource(publication.proxy.inner.clone());
    source
        .replace_instances(vec![ApplicationInstance {
            instance_id: "instance".into(),
            services: vec![healthy, invalid.clone()],
        }])
        .unwrap();
    assert!(
        publication
            .proxy
            .wait_for_services(&[invalid])
            .await
            .is_err()
    );
    let response = publication.proxy.handle(request("/")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "ready"
    );
    drop(source);
    publication.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn accepted_route_forwards_body_query_and_application_credentials() {
    let upstream = Upstream::start(Router::new().fallback(any(
        |request: Request<Body>| async move {
            let result = format!(
                "{}|{}|{}|{}|{}",
                request.uri().path_and_query().unwrap(),
                request.headers().get("host").unwrap().to_str().unwrap(),
                request
                    .headers()
                    .get("authorization")
                    .unwrap()
                    .to_str()
                    .unwrap(),
                request.headers().get("cookie").unwrap().to_str().unwrap(),
                request.headers().contains_key("x-waymark-user-id")
            );
            let body = request.into_body().collect().await.unwrap().to_bytes();
            format!("{result}|{}", String::from_utf8(body.to_vec()).unwrap())
        },
    )))
    .await;
    let publication = Published::new(upstream.backend()).await;
    let request = Request::builder()
        .method("POST")
        .uri("/%65cho?x=%3A%2F")
        .header("host", "App.Example.Test:8443")
        .header("authorization", "Bearer application-secret")
        .header("cookie", "waymark_session=strip; app_sid=keep")
        .header("x-waymark-user-id", "forged")
        .body(Body::from("payload"))
        .unwrap();
    let response = publication.proxy.handle(peer(request)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "/%65cho?x=%3A%2F|App.Example.Test:8443|Bearer application-secret|app_sid=keep|false|payload"
    );
    publication.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn application_set_cookie_passes_unless_it_names_a_waymark_cookie() {
    let upstream = Upstream::start(Router::new().fallback(any(|| async {
        let mut response = http::Response::new(Body::empty());
        for value in [
            &b"waymark_session=forged; Domain=example.test"[..],
            b"app=1; Path=/; HttpOnly",
            b" waymark_dashboard =forged; Domain=example.test",
            b"nameless",
            b"utf=\xC3\xA9",
            b"waymark_login_challenge=forged; Path=/web/session",
            b"Waymark_Session=other",
        ] {
            response.headers_mut().append(
                http::header::SET_COOKIE,
                http::HeaderValue::from_bytes(value).unwrap(),
            );
        }
        response
    })))
    .await;
    let publication = Published::new(upstream.backend()).await;
    let response = publication.proxy.handle(request("/")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookies: Vec<_> = response
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    assert_eq!(
        cookies,
        [
            &b"app=1; Path=/; HttpOnly"[..],
            b"nameless",
            b"utf=\xC3\xA9",
            b"Waymark_Session=other",
        ]
    );
    publication.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn response_streams_before_completion_and_route_removal_closes_it() {
    let (sender, receiver) = mpsc::channel::<Result<Bytes, Infallible>>(2);
    let receiver = Arc::new(Mutex::new(Some(receiver)));
    let upstream = Upstream::start(Router::new().route(
        "/stream",
        get(move || {
            let receiver = receiver.clone();
            async move {
                (
                    [(http::header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(ReceiverStream::new(receiver.lock().await.take().unwrap())),
                )
            }
        }),
    ))
    .await;
    let mut publication = Published::new(upstream.backend()).await;
    sender
        .send(Ok(Bytes::from_static(b"data: first\n\n")))
        .await
        .unwrap();
    let mut response = tokio::time::timeout(
        Duration::from_secs(1),
        publication.proxy.handle(request("/stream")),
    )
    .await
    .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(1), response.body_mut().frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first.into_data().unwrap(), "data: first\n\n");
    publication.retire().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), response.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert_eq!(
        publication.proxy.handle(request("/")).await.status(),
        StatusCode::NOT_FOUND
    );
    drop(response);
    drop(sender);
    publication.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn unsupported_access_and_ambiguous_paths_never_reach_application() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let upstream = Upstream::start(Router::new().fallback(any(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        async { "should not be called" }
    })))
    .await;
    let publication = Published::new(upstream.backend()).await;
    for path in ["/admin%2fsecret", "/a/../admin", "/%252e/admin"] {
        assert_eq!(
            publication.proxy.handle(request(path)).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    publication.install("/", crate::proxy::Authorization::User);
    assert_eq!(
        publication.proxy.handle(request("/")).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    publication.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn websocket_upgrade_forwards_both_directions_and_closes_with_route() {
    let upstream = Upstream::start(Router::new().route(
        "/",
        get(|upgrade: WebSocketUpgrade| async move {
            upgrade
                .on_upgrade(|mut socket| async move {
                    while let Some(Ok(message)) = socket.next().await {
                        if socket.send(message).await.is_err() {
                            break;
                        }
                    }
                })
                .into_response()
        }),
    ))
    .await;
    let mut publication = Published::new(upstream.backend()).await;
    let (client, server) = tokio::io::duplex(16 * 1024);
    let proxy = publication.proxy.clone();
    let ingress = tokio::spawn(async move {
        let service = hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
            let proxy = proxy.clone();
            async move { Ok::<_, Infallible>(proxy.handle(peer(request.map(Body::new))).await) }
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), service)
            .with_upgrades()
            .await
            .unwrap();
    });
    let (mut browser, _) = tokio_tungstenite::client_async("ws://app.example.test/", client)
        .await
        .unwrap();
    browser
        .send(tokio_tungstenite::tungstenite::Message::Text(
            "hello".into(),
        ))
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), browser.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_text()
            .unwrap(),
        "hello"
    );
    publication.retire().await;
    let ended = tokio::time::timeout(Duration::from_secs(1), browser.next())
        .await
        .unwrap();
    assert!(
        ended.is_none()
            || matches!(
                ended,
                Some(Err(_) | Ok(tokio_tungstenite::tungstenite::Message::Close(_)))
            )
    );
    drop(browser);
    ingress.await.unwrap();
    publication.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn an_effectful_application_error_is_not_retried() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let upstream = Upstream::start(Router::new().fallback(any(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        async {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "operation already executed",
            )
        }
    })))
    .await;
    let publication = Published::new(upstream.backend()).await;
    let mut request = request("/effect");
    *request.method_mut() = http::Method::POST;
    let response = publication.proxy.handle(peer(request)).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    publication.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn a_private_path_does_not_disable_other_public_paths() {
    let upstream =
        Upstream::start(Router::new().fallback(any(|| async { "public response" }))).await;
    let publication = Published::new(upstream.backend()).await;
    publication.install("/admin", crate::proxy::Authorization::User);
    assert_eq!(
        publication.proxy.handle(request("/%61dmin")).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        publication
            .proxy
            .handle(request("/administrator"))
            .await
            .status(),
        StatusCode::OK
    );
    publication.shutdown().await;
    upstream.shutdown().await;
}
