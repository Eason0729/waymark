use crate::protocol::{ErrorCode, Interconnect, OperationError, *};
use crate::proxy::forwarding_tests::Upstream;
use crate::proxy::{
    Authorization, Inner, Proxy, ProxyConfig, RateLimiter, RoutingTable,
    authentication::AuthenticationCache, forwarding::Forwarding,
};
use axum::{
    Router,
    body::Body,
    response::IntoResponse,
    routing::{any, get},
};
use futures_util::{SinkExt, StreamExt};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[derive(Clone)]
struct Api(Arc<ApiState>);
struct ApiState {
    result: Mutex<Result<Authentication, OperationError>>,
    calls: AtomicUsize,
    hold: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
}
impl Api {
    fn new(auth: Authentication) -> Self {
        Self(Arc::new(ApiState {
            result: Mutex::new(Ok(auth)),
            calls: AtomicUsize::new(0),
            hold: Mutex::new(None),
        }))
    }
    fn user(name: &str, admin: bool) -> Self {
        Self::new(user(name, admin))
    }
    fn set(&self, result: Result<Authentication, OperationError>) {
        *self.0.result.lock().unwrap() = result;
    }
    fn hold_next(&self) -> (oneshot::Sender<()>, oneshot::Receiver<()>) {
        let (tx, rx) = oneshot::channel();
        let (entered, ready) = oneshot::channel();
        *self.0.hold.lock().unwrap() = Some((entered, rx));
        (tx, ready)
    }
    fn calls(&self) -> usize {
        self.0.calls.load(Ordering::SeqCst)
    }
}
fn user(name: &str, admin: bool) -> Authentication {
    Authentication {
        identity: Some(authentication::Identity::User(User {
            name: name.into(),
            admin,
        })),
        expires_at: Some((SystemTime::now() + Duration::from_secs(3600)).into()),
    }
}
fn mcp(name: Option<&str>, admin: bool, label: &str) -> Authentication {
    Authentication {
        identity: Some(authentication::Identity::Mcp(McpAuthentication {
            user: name.map(|name| User {
                name: name.into(),
                admin,
            }),
            labels: vec![label.into()],
        })),
        expires_at: Some((SystemTime::now() + Duration::from_secs(3600)).into()),
    }
}
#[tonic::async_trait]
impl Interconnect for Api {
    async fn authenticate(
        &self,
        _request: tonic::Request<Token>,
    ) -> Result<tonic::Response<Authentication>, tonic::Status> {
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        let result = self.0.result.lock().unwrap().clone();
        let hold = self.0.hold.lock().unwrap().take();
        if let Some((entered, hold)) = hold {
            let _ = entered.send(());
            let _ = hold.await;
        }
        result
            .map(tonic::Response::new)
            .map_err(tonic::Status::from)
    }
    async fn get_tunnel(
        &self,
        _: tonic::Request<()>,
    ) -> Result<tonic::Response<Tunnel>, tonic::Status> {
        panic!("unexpected get_tunnel")
    }
    async fn add_route(
        &self,
        _: tonic::Request<Route>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        panic!("unexpected add_route")
    }
    async fn connect(
        &self,
        _: tonic::Request<tonic::Streaming<Labels>>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        panic!("unexpected connect")
    }
    async fn logout(&self, _: tonic::Request<Token>) -> Result<tonic::Response<()>, tonic::Status> {
        panic!("unexpected logout")
    }
}
struct Fixture {
    proxy: Proxy,
    api: Api,
}
impl Fixture {
    fn new(api: Api, backend: crate::proxy::BackendRef, rule: Authorization, path: &str) -> Self {
        Self::with_limiter(api, backend, rule, path, RateLimiter::default())
    }
    fn with_limiter(
        api: Api,
        backend: crate::proxy::BackendRef,
        rule: Authorization,
        path: &str,
        limiter: RateLimiter,
    ) -> Self {
        let (changed, _) = tokio::sync::watch::channel(0);
        let inner = Arc::new(Inner {
            routing_changed: tokio::sync::watch::channel(0).0,
            routing: std::sync::RwLock::new(RoutingTable::default()),
            tasks: TaskTracker::new(),
            instances_changed: changed,
            closed: CancellationToken::new(),
            limiter,
            config: ProxyConfig {
                management_hostname: "login.example.test".into(),
            },
            authentication: Arc::new(AuthenticationCache::default()),
        });
        inner
            .authentication
            .connected(crate::interconnect::in_process(api.clone()));
        let result = Self {
            proxy: Proxy { inner },
            api,
        };
        result.route(path, rule, backend);
        result
    }
    fn route(&self, path: &str, rule: Authorization, backend: crate::proxy::BackendRef) {
        self.proxy.inner.routing.write().unwrap().forwarding.insert(
            ("app".into(), path.into()),
            Arc::new(Forwarding::new(
                "app.example.test".into(),
                rule,
                vec![(path.into(), backend)],
            )),
        );
    }
    /// Wait until cached identities, including those of open streams, must be authenticated again.
    async fn outlive_cache(&self) {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    fn disconnect(&self) {
        let id = self.proxy.inner.authentication.connection().id;
        self.proxy.inner.authentication.disconnected_from(id);
    }
    async fn shutdown(self) {
        self.proxy.inner.stop();
        self.proxy.inner.tasks.close();
        self.proxy.inner.tasks.wait().await;
    }
}
fn request(path: &str, credential: Option<(&str, &str)>) -> Request<Body> {
    let mut request = Request::builder()
        .uri(path)
        .header("host", "app.example.test")
        .extension(axum::extract::ConnectInfo(
            "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
        ));
    if let Some((name, value)) = credential {
        request = request.header(name, value);
    }
    request.body(Body::empty()).unwrap()
}
const COOKIE: Option<(&str, &str)> = Some(("cookie", "waymark_session=token; application=keep"));
const BEARER: Option<(&str, &str)> = Some(("authorization", "Bearer token"));

#[tokio::test]
async fn cookie_rules_forward_the_signed_in_user_and_strip_forged_identity() {
    let upstream = Upstream::start(Router::new().fallback(any(
        |request: Request<Body>| async move {
            let header = |name| {
                request
                    .headers()
                    .get(name)
                    .map_or("-", |v: &http::HeaderValue| v.to_str().unwrap())
                    .to_owned()
            };
            format!(
                "{}|{}|{}|{}",
                header("remote-user"),
                header("x-waymark-admin"),
                header("remote_user"),
                header("x_waymark_admin"),
            )
        },
    )))
    .await;
    let forged = |credential: Option<(&str, &str)>| {
        let mut request = request("/", credential);
        let headers = request.headers_mut();
        headers.insert("remote-user", "mallory".parse().unwrap());
        headers.insert("x-waymark-admin", "true".parse().unwrap());
        headers.insert("remote_user", "mallory".parse().unwrap());
        headers.insert("x_waymark_admin", "true".parse().unwrap());
        // A hop-by-hop header list must not remove the identity the proxy sets.
        headers.insert(
            "connection",
            "remote-user, x-waymark-admin".parse().unwrap(),
        );
        request
    };
    for (rule, identity, credential, expected) in [
        (
            Authorization::User,
            user("alice", false),
            COOKIE,
            "alice|false|-|-",
        ),
        (
            Authorization::Admin,
            user("root", true),
            COOKIE,
            "root|true|-|-",
        ),
        (
            Authorization::NamedUser("bob".into()),
            user("bob", false),
            COOKIE,
            "bob|false|-|-",
        ),
        (
            Authorization::OptionalUser,
            user("alice", false),
            COOKIE,
            "alice|false|-|-",
        ),
        (
            Authorization::OptionalUser,
            user("alice", false),
            None,
            "-|-|-|-",
        ),
        (
            Authorization::OptionalAdmin,
            user("root", true),
            COOKIE,
            "root|true|-|-",
        ),
        (
            Authorization::OptionalAdmin,
            user("alice", false),
            COOKIE,
            "-|-|-|-",
        ),
        (
            Authorization::Public,
            user("alice", false),
            COOKIE,
            "-|-|-|-",
        ),
        (
            Authorization::Mcp,
            mcp(Some("alice"), true, "app"),
            BEARER,
            "-|-|-|-",
        ),
        (
            Authorization::User,
            user("bad\nname", false),
            COOKIE,
            "-|-|-|-",
        ),
    ] {
        let f = Fixture::new(Api::new(identity), upstream.backend(), rule, "/");
        let response = f.proxy.handle(forged(credential)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, expected);
        f.shutdown().await;
    }
    upstream.shutdown().await;
}
#[tokio::test]
async fn application_cookies_reach_the_backend_unchanged_without_waymark_cookies() {
    let upstream = Upstream::start(Router::new().fallback(any(
        |request: Request<Body>| async move {
            request
                .headers()
                .get("cookie")
                .map_or(Vec::new(), |v| v.as_bytes().to_vec())
        },
    )))
    .await;
    let f = Fixture::new(
        Api::new(user("alice", false)),
        upstream.backend(),
        Authorization::User,
        "/",
    );
    let mut request = request("/", None);
    // A nameless pair and a UTF-8 value are application cookies too.
    request.headers_mut().insert(
        "cookie",
        http::HeaderValue::from_bytes(
            b"waymark_session=token; app=1; nameless; utf=\xC3\xA9; waymark_dashboard=d",
        )
        .unwrap(),
    );
    request.headers_mut().append(
        "cookie",
        "waymark_login_challenge=c; Waymark_Session=other"
            .parse()
            .unwrap(),
    );
    let response = f.proxy.handle(request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        &body[..],
        b"app=1; nameless; utf=\xC3\xA9; Waymark_Session=other"
    );
    f.shutdown().await;
    upstream.shutdown().await;
}
#[tokio::test]
async fn changed_routes_withhold_backends_until_forwarding_is_rebuilt() {
    let upstream = Upstream::start(Router::new().fallback(any(|| async { "reached" }))).await;
    let f = Fixture::new(
        Api::new(user("alice", false)),
        upstream.backend(),
        Authorization::Public,
        "/",
    );
    // No Interconnect client runs, so only the inventory writer changes the forwarding.
    let mut source = crate::proxy::ApplicationSource(f.proxy.inner.clone());
    let replace = |source: &mut crate::proxy::ApplicationSource,
                   routes: &[(&str, Authorization)]| {
        let services = routes
            .iter()
            .map(|(path, authorization)| crate::proxy::Service {
                label: "app".into(),
                route: crate::proxy::ServiceRoute::new(Some(path), authorization.clone()).unwrap(),
                backend: upstream.backend(),
            })
            .collect();
        source
            .replace_instances(vec![crate::proxy::ApplicationInstance {
                instance_id: "replacement".into(),
                services,
            }])
            .unwrap();
    };
    replace(&mut source, &[("/", Authorization::Public)]);
    let response = f.proxy.handle(request("/", None)).await;
    assert_eq!(response.status(), StatusCode::OK);
    replace(&mut source, &[("/", Authorization::Admin)]);
    let response = f.proxy.handle(request("/", None)).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    // An added path would otherwise be served through the public `/`.
    replace(
        &mut source,
        &[
            ("/", Authorization::Public),
            ("/admin", Authorization::Admin),
        ],
    );
    let response = f.proxy.handle(request("/admin", None)).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(source);
    f.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn optional_cookie_distinguishes_invalid_identity_from_unavailable_lookup() {
    let upstream = Upstream::start(Router::new().fallback(any(|| async { "allowed" }))).await;
    let f = Fixture::new(
        Api::user("alice", false),
        upstream.backend(),
        Authorization::OptionalUser,
        "/",
    );
    f.disconnect();
    assert_eq!(
        f.proxy.handle(request("/", None)).await.status(),
        StatusCode::OK
    );
    assert_eq!(f.api.calls(), 0);
    assert_eq!(
        f.proxy.handle(request("/", COOKIE)).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    f.proxy
        .inner
        .authentication
        .connected(crate::interconnect::in_process(f.api.clone()));
    f.api.set(Err(OperationError::new(
        ErrorCode::Unauthenticated,
        "invalid",
    )));
    assert_eq!(
        f.proxy.handle(request("/", COOKIE)).await.status(),
        StatusCode::OK
    );
    f.api.set(Err(OperationError::new(
        ErrorCode::Unavailable,
        "unavailable",
    )));
    assert_eq!(
        f.proxy.handle(request("/", COOKIE)).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    f.shutdown().await;
    upstream.shutdown().await;
}
/// A subresource or `fetch()` cannot follow a cross-origin redirect to sign-in.
#[tokio::test]
async fn only_page_loads_redirect_to_sign_in() {
    let upstream = Upstream::start(Router::new().fallback(any(|| async { "allowed" }))).await;
    let f = Fixture::new(
        Api::user("alice", false),
        upstream.backend(),
        Authorization::User,
        "/",
    );
    let fetch = |mode| {
        let mut request = request("/manifest.webmanifest", None);
        request
            .headers_mut()
            .insert("sec-fetch-mode", http::HeaderValue::from_static(mode));
        request
    };
    for mode in ["no-cors", "cors", "same-origin", "websocket"] {
        let response = f.proxy.handle(fetch(mode)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{mode}");
        assert!(!response.headers().contains_key("location"), "{mode}");
        assert_eq!(response.headers()["cache-control"], "no-store", "{mode}");
    }
    let response = f.proxy.handle(fetch("navigate")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    f.shutdown().await;
    upstream.shutdown().await;
}
#[tokio::test]
async fn login_redirect_retains_path_and_query_and_ambiguous_cookies_are_rejected() {
    let upstream = Upstream::start(Router::new().fallback(any(|| async { "allowed" }))).await;
    let f = Fixture::new(
        Api::user("alice", false),
        upstream.backend(),
        Authorization::User,
        "/",
    );
    let response = f
        .proxy
        .handle(request("/app/%62?return=somewhere&x=1", None))
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let url = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    assert_eq!(url.host_str(), Some("login.example.test"));
    assert_eq!(url.path(), "/login");
    assert_eq!(
        url.query_pairs()
            .find(|(k, _)| k == "return_url")
            .unwrap()
            .1,
        "https://app.example.test/app/%62?return=somewhere&x=1"
    );
    let duplicate = Some(("cookie", "waymark_session=one; waymark_session=two"));
    assert_eq!(
        f.proxy.handle(request("/", duplicate)).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(f.api.calls(), 0);
    f.shutdown().await;
    upstream.shutdown().await;
}
#[tokio::test]
async fn mcp_strips_the_bearer_and_answers_a_denied_token_with_403() {
    let upstream = Upstream::start(Router::new().fallback(any(
        |request: Request<Body>| async move {
            assert!(!request.headers().contains_key("authorization"));
            "allowed"
        },
    )))
    .await;
    // `decide` covers every rule; these rows check the response of each outcome.
    for (rule, identity, status) in [
        (Authorization::Mcp, mcp(None, false, "app"), StatusCode::OK),
        (
            Authorization::Mcp,
            mcp(Some("alice"), true, "other"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let f = Fixture::new(Api::new(identity), upstream.backend(), rule, "/tools");
        let response = f.proxy.handle(request("/tools/call", BEARER)).await;
        assert_eq!(response.status(), status);
        drop(response);
        f.shutdown().await;
    }
    upstream.shutdown().await;
}
#[tokio::test]
async fn mcp_discovery_is_public_and_public_routes_keep_their_own_discovery() {
    let upstream =
        Upstream::start(Router::new().fallback(any(|| async { "upstream metadata" }))).await;
    let f = Fixture::new(
        Api::new(mcp(None, false, "app")),
        upstream.backend(),
        Authorization::Mcp,
        "/tools",
    );
    let response = f.proxy.handle(request("/tools", COOKIE)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response.headers()["www-authenticate"].to_str().unwrap();
    assert!(challenge.contains(
        r#"resource_metadata="https://app.example.test/.well-known/oauth-protected-resource/tools""#
    ));
    assert!(challenge.contains(r#"scope="mcp""#));
    f.disconnect();
    let metadata = f
        .proxy
        .handle(request("/.well-known/oauth-protected-resource/tools", None))
        .await;
    assert_eq!(metadata.status(), StatusCode::OK);
    let metadata: serde_json::Value =
        serde_json::from_slice(&metadata.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(metadata["resource"], "https://app.example.test/tools");
    assert_eq!(
        metadata["authorization_servers"][0],
        "https://login.example.test"
    );
    assert_eq!(f.api.calls(), 0);
    f.route("/", Authorization::Public, upstream.backend());
    let response = f
        .proxy
        .handle(request("/.well-known/oauth-protected-resource", None))
        .await;
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "upstream metadata"
    );
    f.shutdown().await;
    upstream.shutdown().await;
}
#[tokio::test(start_paused = true)]
async fn cached_identity_expires_at_the_smaller_of_one_second_and_token_expiry() {
    let cache = AuthenticationCache::default();
    let api = Api::user("alice", false);
    cache.connected(crate::interconnect::in_process(api.clone()));
    let closed = CancellationToken::new();
    for _ in 0..2 {
        cache.authenticate("token", &closed).await.unwrap();
    }
    assert_eq!(api.calls(), 1);
    tokio::time::advance(Duration::from_millis(999)).await;
    cache.authenticate("token", &closed).await.unwrap();
    assert_eq!(api.calls(), 1);
    tokio::time::advance(Duration::from_millis(1)).await;
    cache.authenticate("token", &closed).await.unwrap();
    assert_eq!(api.calls(), 2);
    let mut short = user("alice", false);
    short.expires_at = Some((SystemTime::now() + Duration::from_millis(100)).into());
    api.set(Ok(short));
    tokio::time::advance(Duration::from_secs(1)).await;
    cache.authenticate("token", &closed).await.unwrap();
    tokio::time::advance(Duration::from_millis(101)).await;
    cache.authenticate("token", &closed).await.unwrap();
    assert_eq!(api.calls(), 4);
}
#[tokio::test(start_paused = true)]
async fn concurrent_misses_wait_for_one_rpc_and_retry_after_its_caller_cancels() {
    let cache = AuthenticationCache::default();
    let api = Api::user("alice", false);
    cache.connected(crate::interconnect::in_process(api.clone()));
    let cancelled = CancellationToken::new();
    let active = CancellationToken::new();
    let (_release, entered) = api.hold_next();
    let first = cache.authenticate("token", &cancelled);
    let second = cache.authenticate("token", &active);
    tokio::pin!(first, second);

    assert!(futures_util::poll!(&mut first).is_pending());
    entered.await.unwrap();
    assert!(futures_util::poll!(&mut second).is_pending());
    assert_eq!(api.calls(), 1);

    cache.authenticate("other-token", &active).await.unwrap();
    assert_eq!(api.calls(), 2);

    // Cancelling the caller that owns the lookup lets the waiting caller look up once.
    cancelled.cancel();
    assert_eq!(
        first.await.err(),
        Some(crate::proxy::authentication::AuthenticationError::Unavailable)
    );
    second.await.unwrap();
    assert_eq!(api.calls(), 3);
    cache.authenticate("token", &active).await.unwrap();
    assert_eq!(api.calls(), 3);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_miss_reuses_the_identity_its_predecessor_looked_up() {
    for _ in 0..64 {
        let cache = Arc::new(AuthenticationCache::default());
        let api = Api::user("alice", false);
        cache.connected(crate::interconnect::in_process(api.clone()));
        let (release, entered) = api.hold_next();
        let lookup = |cache: Arc<AuthenticationCache>| {
            tokio::spawn(
                async move { cache.authenticate("token", &CancellationToken::new()).await },
            )
        };
        let first = lookup(cache.clone());
        entered.await.unwrap();
        let second = lookup(cache.clone());
        // Let the second caller queue behind the first caller's lookup.
        tokio::time::sleep(Duration::from_millis(5)).await;
        let _ = release.send(());
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        assert_eq!(api.calls(), 1);
    }
}
#[tokio::test(start_paused = true)]
async fn a_slow_lookup_takes_at_most_one_second_and_can_be_retried() {
    let cache = AuthenticationCache::default();
    let api = Api::user("alice", true);
    cache.connected(crate::interconnect::in_process(api.clone()));
    let active = CancellationToken::new();
    let (_release, entered) = api.hold_next();
    let first = cache.authenticate("token", &active);
    tokio::pin!(first);

    assert!(futures_util::poll!(&mut first).is_pending());
    entered.await.unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        first.await.err(),
        Some(crate::proxy::authentication::AuthenticationError::Unavailable)
    );

    api.set(Ok(user("alice", false)));
    let second = cache.authenticate("token", &active).await.unwrap();
    assert_eq!(
        second.identity,
        crate::proxy::authentication::Identity::User(User {
            name: "alice".into(),
            admin: false
        })
    );
    assert_eq!(api.calls(), 2);
}
#[tokio::test]
async fn reconnection_discards_an_authentication_response_that_was_already_in_flight() {
    let cache = Arc::new(AuthenticationCache::default());
    let api = Api::user("alice", true);
    let id = cache.connected(crate::interconnect::in_process(api.clone()));
    let (release, entered) = api.hold_next();
    let query = cache.clone();
    let lookup =
        tokio::spawn(async move { query.authenticate("token", &CancellationToken::new()).await });
    entered.await.unwrap();
    api.set(Ok(user("alice", false)));
    let next = cache.connected(crate::interconnect::in_process(api.clone()));
    let _ = release.send(());
    let result = lookup.await.unwrap().unwrap();
    assert!(matches!(
        result.identity,
        crate::proxy::authentication::Identity::User(User { admin: false, .. })
    ));
    assert_eq!(api.calls(), 2);
    cache.disconnected_from(id);
    assert!(cache.connection().connected);
    cache.disconnected_from(next);
    assert!(!cache.connection().connected);
}
async fn sse() -> (
    Upstream,
    mpsc::Sender<Result<bytes::Bytes, std::convert::Infallible>>,
) {
    let (sender, receiver) = mpsc::channel(8);
    let receiver = Arc::new(tokio::sync::Mutex::new(Some(receiver)));
    let upstream = Upstream::start(Router::new().fallback(any(move || {
        let receiver = receiver.clone();
        async move {
            (
                [(http::header::CONTENT_TYPE, "text/event-stream")],
                Body::from_stream(ReceiverStream::new(receiver.lock().await.take().unwrap())),
            )
        }
    })))
    .await;
    (upstream, sender)
}
#[tokio::test(start_paused = true)]
async fn idle_sse_pauses_after_one_second_resumes_and_closes_on_revocation() {
    let (upstream, sender) = sse().await;
    let f = Fixture::new(
        Api::user("alice", true),
        upstream.backend(),
        Authorization::Admin,
        "/",
    );
    sender
        .send(Ok(bytes::Bytes::from_static(b"first")))
        .await
        .unwrap();
    let mut response = f.proxy.handle(request("/events", COOKIE)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .body_mut()
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap(),
        "first"
    );
    let (release, entered) = f.api.hold_next();
    f.outlive_cache().await;
    entered.await.unwrap();
    sender
        .send(Ok(bytes::Bytes::from_static(b"second")))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(25), response.body_mut().frame())
            .await
            .is_err()
    );
    release.send(()).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), response.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap(),
        "second"
    );
    f.api.set(Err(OperationError::new(
        ErrorCode::Unauthenticated,
        "revoked",
    )));
    f.outlive_cache().await;
    let closed = tokio::time::timeout(Duration::from_secs(1), response.body_mut().frame())
        .await
        .unwrap();
    assert!(closed.is_none_or(|r| r.is_err()));
    assert_eq!(f.api.calls(), 3);
    drop(response);
    f.shutdown().await;
    upstream.shutdown().await;
}
#[tokio::test(start_paused = true)]
async fn connection_loss_pauses_existing_private_streams_and_reconnect_needs_fresh_identity() {
    let (upstream, sender) = sse().await;
    let f = Fixture::new(
        Api::user("alice", false),
        upstream.backend(),
        Authorization::User,
        "/",
    );
    sender
        .send(Ok(bytes::Bytes::from_static(b"first")))
        .await
        .unwrap();
    let mut response = f.proxy.handle(request("/events", COOKIE)).await;
    response.body_mut().frame().await.unwrap().unwrap();
    f.disconnect();
    assert_eq!(
        f.proxy.handle(request("/other", COOKIE)).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    sender
        .send(Ok(bytes::Bytes::from_static(b"second")))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(25), response.body_mut().frame())
            .await
            .is_err()
    );
    assert_eq!(f.api.calls(), 1);
    f.proxy
        .inner
        .authentication
        .connected(crate::interconnect::in_process(f.api.clone()));
    assert_eq!(
        response
            .body_mut()
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap(),
        "second"
    );
    assert_eq!(f.api.calls(), 2);
    f.disconnect();
    tokio::time::advance(Duration::from_millis(2999)).await;
    assert!(futures_util::poll!(Box::pin(response.body_mut().frame())).is_pending());
    tokio::time::advance(Duration::from_millis(1)).await;
    let closed = response.body_mut().frame().await;
    assert!(closed.is_none_or(|r| r.is_err()));
    drop(response);
    f.shutdown().await;
    upstream.shutdown().await;
}
#[tokio::test(start_paused = true)]
async fn known_expiry_closes_an_idle_stream_without_waiting_for_another_frame() {
    let (upstream, sender) = sse().await;
    let mut identity = user("alice", false);
    identity.expires_at = Some((SystemTime::now() + Duration::from_millis(100)).into());
    let f = Fixture::new(
        Api::new(identity),
        upstream.backend(),
        Authorization::User,
        "/",
    );
    sender
        .send(Ok(bytes::Bytes::from_static(b"first")))
        .await
        .unwrap();
    let mut response = f.proxy.handle(request("/events", COOKIE)).await;
    response.body_mut().frame().await.unwrap().unwrap();
    let expired = response.body_mut().frame();
    tokio::pin!(expired);
    assert!(futures_util::poll!(&mut expired).is_pending());
    tokio::time::advance(Duration::from_millis(101)).await;
    assert!(expired.await.is_none_or(|r| r.is_err()));
    drop(response);
    f.shutdown().await;
    upstream.shutdown().await;
}
#[tokio::test(start_paused = true)]
async fn websocket_uploads_and_downloads_wait_for_fresh_authentication() {
    use axum::extract::ws::WebSocketUpgrade;
    let messages = Arc::new(AtomicUsize::new(0));
    let count = messages.clone();
    let upstream = Upstream::start(Router::new().route(
        "/",
        get(move |upgrade: WebSocketUpgrade| {
            let count = count.clone();
            async move {
                upgrade
                    .on_upgrade(move |mut socket| async move {
                        while let Some(Ok(message)) = socket.next().await {
                            count.fetch_add(1, Ordering::SeqCst);
                            if socket.send(message).await.is_err() {
                                break;
                            }
                        }
                    })
                    .into_response()
            }
        }),
    ))
    .await;
    let f = Fixture::new(
        Api::user("alice", false),
        upstream.backend(),
        Authorization::User,
        "/",
    );
    let proxy = f.proxy.clone();
    let (client, server) = tokio::io::duplex(16 * 1024);
    let ingress = tokio::spawn(async move {
        let service = hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
            let proxy = proxy.clone();
            async move {
                let mut request = request.map(Body::new);
                request.extensions_mut().insert(axum::extract::ConnectInfo(
                    "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                ));
                Ok::<_, std::convert::Infallible>(proxy.handle(request).await)
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(server), service)
            .with_upgrades()
            .await;
    });
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
    let mut handshake = "ws://app.example.test/".into_client_request().unwrap();
    handshake
        .headers_mut()
        .insert("cookie", "waymark_session=token".parse().unwrap());
    let (mut browser, _) = tokio_tungstenite::client_async(handshake, client)
        .await
        .unwrap();
    browser.send(Message::Text("first".into())).await.unwrap();
    assert_eq!(
        browser.next().await.unwrap().unwrap().into_text().unwrap(),
        "first"
    );
    let (release, entered) = f.api.hold_next();
    f.outlive_cache().await;
    entered.await.unwrap();
    browser.send(Message::Text("second".into())).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(25), browser.next())
            .await
            .is_err()
    );
    assert_eq!(messages.load(Ordering::SeqCst), 1);
    release.send(()).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), browser.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_text()
            .unwrap(),
        "second"
    );
    assert_eq!(messages.load(Ordering::SeqCst), 2);
    f.api.set(Err(OperationError::new(
        ErrorCode::Unauthenticated,
        "revoked",
    )));
    f.outlive_cache().await;
    let closed = tokio::time::timeout(Duration::from_secs(1), browser.next())
        .await
        .unwrap();
    assert!(closed.is_none_or(|r| r.is_err() || matches!(r, Ok(Message::Close(_)))));
    drop(browser);
    ingress.await.unwrap();
    f.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn revocation_and_reconnection_reach_existing_streams_within_one_second() {
    use crate::management::{Core, CoreConfig, CoreOptions, authentication::EncryptionKey};
    use crate::proxy::{ApplicationInstance, ProxyRunner, Service, ServiceRoute};
    for disconnect in [false, true] {
        let (core, account) = Core::start(CoreOptions::new(
            CoreConfig {
                zone: "example.test".into(),
                hostname: "login.example.test".into(),
            },
            EncryptionKey::new([51; 32]),
        ))
        .await
        .unwrap();
        let password = account.unwrap().password;
        let crate::management::authentication::BrowserLogin::Session {
            session_token: login,
            dashboard_token: dashboard,
            ..
        } = core.sign_in("admin", &password, None).await.unwrap()
        else {
            panic!("admin sign-in requires a second factor");
        };
        let admin = core.current_user(&dashboard).await.unwrap().id;
        core.enroll_user(&dashboard, "other", "A separate password", true)
            .await
            .unwrap();
        let (sender, receiver) = mpsc::channel::<Result<bytes::Bytes, std::convert::Infallible>>(8);
        let receiver = Arc::new(tokio::sync::Mutex::new(Some(receiver)));
        let upstream = Upstream::start(
            Router::new()
                .route(
                    "/events",
                    get(move || {
                        let receiver = receiver.clone();
                        async move {
                            (
                                [(http::header::CONTENT_TYPE, "text/event-stream")],
                                Body::from_stream(ReceiverStream::new(
                                    receiver.lock().await.take().unwrap(),
                                )),
                            )
                        }
                    }),
                )
                .fallback(any(|| async { "public" })),
        )
        .await;
        let installation_access_token = core
            .bootstrap_local(
                "core",
                Some(crate::management::AssignedTunnel {
                    id: "tunnel".into(),
                    token: "connector".into(),
                }),
            )
            .await
            .unwrap();
        let (client, proxy, mut source) = ProxyRunner::new(
            core.in_process_client(installation_access_token),
            core.rate_limiter(),
            ProxyConfig {
                management_hostname: "login.example.test".into(),
            },
        )
        .unwrap();
        source
            .replace_instances(vec![ApplicationInstance {
                instance_id: "service".into(),
                services: [
                    ("/", Authorization::Admin),
                    ("/public", Authorization::Public),
                ]
                .into_iter()
                .map(|(path, authorization)| Service {
                    label: "app".into(),
                    route: ServiceRoute::new(Some(path), authorization).unwrap(),
                    backend: upstream.backend(),
                })
                .collect(),
            }])
            .unwrap();
        let stop = CancellationToken::new();
        let running = tokio::spawn(client.run(stop.clone()));
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if proxy.inner.authentication.connection().connected
                    && !proxy.inner.routing.read().unwrap().forwarding.is_empty()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        sender
            .send(Ok(bytes::Bytes::from_static(b"first")))
            .await
            .unwrap();
        let cookie = format!("waymark_session={}", login.as_str());
        let credential = Some(("cookie", cookie.as_str()));
        let mut response = proxy.handle(request("/events", credential)).await;
        assert_eq!(response.status(), StatusCode::OK);
        response.body_mut().frame().await.unwrap().unwrap();
        if disconnect {
            proxy
                .inner
                .routing
                .read()
                .unwrap()
                .session_cancel
                .as_ref()
                .unwrap()
                .cancel();
            tokio::time::timeout(Duration::from_secs(1), async {
                while proxy.inner.authentication.connection().connected {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                proxy.handle(request("/events", credential)).await.status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        let public = proxy.handle(request("/public", None)).await;
        assert_eq!(
            public.into_body().collect().await.unwrap().to_bytes(),
            "public"
        );
        core.change_user_status(&dashboard, &admin, Some(false), None)
            .await
            .unwrap();
        // Without a disconnect, the next reauthentication (within one second) sees the demotion.
        let limit = Duration::from_millis(if disconnect { 3000 } else { 1500 });
        let closed = tokio::time::timeout(limit, response.body_mut().frame())
            .await
            .unwrap();
        assert!(closed.is_none_or(|r| r.is_err()));
        tokio::time::timeout(Duration::from_secs(3), async {
            while !proxy.inner.authentication.connection().connected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            proxy.handle(request("/events", credential)).await.status(),
            StatusCode::FORBIDDEN
        );
        drop(response);
        stop.cancel();
        running.await.unwrap().unwrap();
        drop(source);
        core.shutdown().await.unwrap();
        upstream.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn private_uploads_stream_before_completion_and_pause_without_replaying_the_operation() {
    for remains_admin in [false, true] {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let (observed, mut frames) = mpsc::channel(8);
        let upstream = Upstream::start(Router::new().fallback(any(
            move |mut request: Request<Body>| {
                let observed = observed.clone();
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    while let Some(frame) = request.body_mut().frame().await {
                        let Ok(frame) = frame else {
                            break;
                        };
                        if let Ok(bytes) = frame.into_data() {
                            let _ = observed.send(bytes).await;
                        }
                    }
                    "done"
                }
            },
        )))
        .await;
        let f = Fixture::new(
            Api::user("alice", true),
            upstream.backend(),
            Authorization::Admin,
            "/",
        );
        let (input, body) = mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(8);
        let mut upload = request("/effect", COOKIE);
        *upload.method_mut() = http::Method::POST;
        *upload.body_mut() = Body::from_stream(ReceiverStream::new(body));
        let proxy = f.proxy.clone();
        let response = tokio::spawn(async move { proxy.handle(upload).await });
        input
            .send(Ok(bytes::Bytes::from_static(b"first")))
            .await
            .unwrap();
        assert_eq!(frames.recv().await.unwrap(), "first");
        f.api.set(Ok(user("alice", remains_admin)));
        let (release, entered) = f.api.hold_next();
        f.outlive_cache().await;
        entered.await.unwrap();
        input
            .send(Ok(bytes::Bytes::from_static(b"second")))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(25), frames.recv())
                .await
                .is_err()
        );
        release.send(()).unwrap();
        if remains_admin {
            assert_eq!(frames.recv().await.unwrap(), "second");
            drop(input);
            let response = response.await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "done"
            );
        } else {
            let response = tokio::time::timeout(Duration::from_secs(1), response)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            drop(input);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        f.shutdown().await;
        upstream.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_reconnect_does_not_extend_the_three_second_reauthentication_deadline() {
    let (upstream, sender) = sse().await;
    let f = Fixture::new(
        Api::user("alice", false),
        upstream.backend(),
        Authorization::User,
        "/",
    );
    sender
        .send(Ok(bytes::Bytes::from_static(b"first")))
        .await
        .unwrap();
    let mut response = f.proxy.handle(request("/events", COOKIE)).await;
    response.body_mut().frame().await.unwrap().unwrap();
    let (release, entered) = f.api.hold_next();
    f.disconnect();
    tokio::time::advance(Duration::from_millis(2900)).await;
    f.proxy
        .inner
        .authentication
        .connected(crate::interconnect::in_process(f.api.clone()));
    entered.await.unwrap();
    let next = response.body_mut().frame();
    tokio::pin!(next);
    assert!(futures_util::poll!(&mut next).is_pending());
    tokio::time::advance(Duration::from_millis(101)).await;
    assert!(next.await.is_none_or(|r| r.is_err()));
    let _ = release.send(());
    drop(response);
    f.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn private_responses_cannot_inherit_upstream_public_cache_directives() {
    let upstream = Upstream::start(Router::new().fallback(any(|| async {
        (
            [
                ("cache-control", "public, max-age=3600"),
                ("cloudflare-cdn-cache-control", "public, max-age=3600"),
                ("cdn-cache-control", "public, max-age=3600"),
            ],
            "response",
        )
    })))
    .await;
    let f = Fixture::new(
        Api::user("alice", false),
        upstream.backend(),
        Authorization::User,
        "/",
    );
    let response = f.proxy.handle(request("/arbitrary.data", COOKIE)).await;
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(
        !response
            .headers()
            .contains_key("cloudflare-cdn-cache-control")
    );
    assert!(!response.headers().contains_key("cdn-cache-control"));
    let response = f.proxy.handle(request("/arbitrary.data", None)).await;
    assert_eq!(response.headers()["cache-control"], "no-store");
    f.route("/public", Authorization::Public, upstream.backend());
    let response = f
        .proxy
        .handle(request("/public/arbitrary.data", None))
        .await;
    assert_eq!(response.headers()["cache-control"], "public, max-age=3600");
    drop(response);
    f.shutdown().await;
    upstream.shutdown().await;
}
/// A cached private page would load without reaching the proxy, so an expired session
/// could not redirect to sign-in and the page's API requests would fail instead.
#[tokio::test]
async fn only_private_page_loads_bypass_the_browser_cache() {
    let upstream = Upstream::start(Router::new().fallback(any(|| async {
        (
            [
                ("cache-control", "public, max-age=3600, s-maxage=60"),
                ("cdn-cache-control", "public, max-age=3600"),
            ],
            "page",
        )
    })))
    .await;
    let f = Fixture::new(
        Api::user("alice", false),
        upstream.backend(),
        Authorization::User,
        "/",
    );
    let fetch = |credential, mode| {
        let mut request = request("/", credential);
        request
            .headers_mut()
            .insert("sec-fetch-mode", http::HeaderValue::from_static(mode));
        request
    };
    let response = f.proxy.handle(fetch(COOKIE, "navigate")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    drop(response);
    let response = f.proxy.handle(fetch(None, "navigate")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()["cache-control"], "no-store");
    for mode in ["no-cors", "cors"] {
        let response = f.proxy.handle(fetch(COOKIE, mode)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "private, max-age=3600");
        assert!(!response.headers().contains_key("cdn-cache-control"));
    }
    f.shutdown().await;
    upstream.shutdown().await;
}
#[tokio::test]
async fn private_event_streams_stay_private_and_untransformed() {
    let (upstream, sender) = sse().await;
    let f = Fixture::new(
        Api::user("alice", false),
        upstream.backend(),
        Authorization::User,
        "/",
    );
    let mut request = request("/events", COOKIE);
    request
        .headers_mut()
        .insert("sec-fetch-mode", http::HeaderValue::from_static("cors"));
    let response = f.proxy.handle(request).await;
    let directives: Vec<_> = response
        .headers()
        .get_all("cache-control")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(directives, ["private", "no-transform"]);
    drop(response);
    drop(sender);
    f.shutdown().await;
    upstream.shutdown().await;
}
#[tokio::test(start_paused = true)]
async fn optional_user_stream_ends_after_cookie_revocation() {
    let (upstream, sender) = sse().await;
    let f = Fixture::new(
        Api::user("alice", false),
        upstream.backend(),
        Authorization::OptionalUser,
        "/",
    );
    sender
        .send(Ok(bytes::Bytes::from_static(b"first")))
        .await
        .unwrap();
    let mut response = f.proxy.handle(request("/events", COOKIE)).await;
    response.body_mut().frame().await.unwrap().unwrap();
    f.api.set(Err(OperationError::new(
        ErrorCode::Unauthenticated,
        "revoked",
    )));
    f.outlive_cache().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), response.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert_eq!(f.api.calls(), 2);
    drop(response);
    f.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn optional_admin_stream_ends_after_demotion_and_stays_open_for_other_users() {
    for admin in [true, false] {
        let (upstream, sender) = sse().await;
        let f = Fixture::new(
            Api::user("alice", admin),
            upstream.backend(),
            Authorization::OptionalAdmin,
            "/",
        );
        sender
            .send(Ok(bytes::Bytes::from_static(b"first")))
            .await
            .unwrap();
        let mut response = f.proxy.handle(request("/events", COOKIE)).await;
        response.body_mut().frame().await.unwrap().unwrap();
        f.api.set(Ok(user("alice", false)));
        f.outlive_cache().await;
        // Lets the reauthentication monitor, if any, finish before the next frame.
        tokio::time::sleep(Duration::from_millis(100)).await;
        sender
            .send(Ok(bytes::Bytes::from_static(b"second")))
            .await
            .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(1), response.body_mut().frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.is_err(), admin);
        // An anonymous stream is not reauthenticated.
        assert_eq!(f.api.calls(), if admin { 2 } else { 1 });
        drop(response);
        f.shutdown().await;
        upstream.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_reauthentication_reply_outside_the_freshness_window_ends_the_stream() {
    let (upstream, sender) = sse().await;
    let f = Fixture::new(
        Api::user("alice", false),
        upstream.backend(),
        Authorization::User,
        "/",
    );
    sender
        .send(Ok(bytes::Bytes::from_static(b"first")))
        .await
        .unwrap();
    let mut response = f.proxy.handle(request("/events", COOKIE)).await;
    response.body_mut().frame().await.unwrap().unwrap();

    let (release, entered) = f.api.hold_next();
    f.outlive_cache().await;
    entered.await.unwrap();
    tokio::time::advance(Duration::from_millis(1_500)).await;
    release.send(()).unwrap();

    assert!(
        tokio::time::timeout(Duration::from_secs(1), response.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert_eq!(f.api.calls(), 2);
    drop(response);
    drop(sender);
    f.shutdown().await;
    upstream.shutdown().await;
}

/// The spec's Bearer login flow: Core issues an MCP token for one label; the proxy accepts it
/// only on that label's MCP route, strips it, and sees revocation within one second.
#[tokio::test]
async fn oauth_token_reaches_the_approved_mcp_route_and_revocation_closes_it() {
    use crate::management::{
        AssignedTunnel, Core, CoreConfig, CoreOptions,
        authentication::EncryptionKey,
        oauth::{OAuthAuthorizationRequest, OAuthClientMetadata, OAuthTokenRequest},
    };
    use crate::proxy::{ApplicationInstance, ProxyRunner, Service, ServiceRoute};
    use sha2::{Digest, Sha256};
    let (core, account) = Core::start(CoreOptions::new(
        CoreConfig {
            zone: "example.test".into(),
            hostname: "login.example.test".into(),
        },
        EncryptionKey::new([52; 32]),
    ))
    .await
    .unwrap();
    let password = account.unwrap().password;
    let crate::management::authentication::BrowserLogin::Session {
        dashboard_token: dashboard,
        ..
    } = core.sign_in("admin", &password, None).await.unwrap()
    else {
        panic!("admin sign-in requires a second factor");
    };
    let upstream = Upstream::start(Router::new().fallback(any(
        |request: Request<Body>| async move {
            assert!(!request.headers().contains_key("authorization"));
            "tools"
        },
    )))
    .await;
    let access_token = core
        .bootstrap_local(
            "core",
            Some(AssignedTunnel {
                id: "tunnel".into(),
                token: "connector".into(),
            }),
        )
        .await
        .unwrap();
    let (client, proxy, mut source) = ProxyRunner::new(
        core.in_process_client(access_token),
        core.rate_limiter(),
        ProxyConfig {
            management_hostname: "login.example.test".into(),
        },
    )
    .unwrap();
    let mcp = |label: &str| Service {
        label: label.into(),
        route: ServiceRoute::new(None, Authorization::Mcp).unwrap(),
        backend: upstream.backend(),
    };
    source
        .replace_instances(vec![ApplicationInstance {
            instance_id: "service".into(),
            services: vec![mcp("app"), mcp("other")],
        }])
        .unwrap();
    let stop = CancellationToken::new();
    let running = tokio::spawn(client.run(stop.clone()));
    tokio::time::timeout(Duration::from_secs(3), async {
        while !proxy.inner.authentication.connection().connected
            || proxy.inner.routing.read().unwrap().forwarding.len() < 2
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Authorization code with PKCE, approved through the dashboard consent.
    let verifier = "a".repeat(43);
    let challenge = data_encoding::BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes()));
    let client_id = "https://client.example/metadata.json";
    let redirect_uri = "https://client.example/callback";
    let resource = "https://app.example.test/mcp";
    let authorization: OAuthAuthorizationRequest = serde_json::from_value(serde_json::json!({
        "client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code",
        "resource": resource, "scope": "mcp", "code_challenge": challenge,
        "code_challenge_method": "S256", "state": "state",
    }))
    .unwrap();
    let metadata: OAuthClientMetadata = serde_json::from_value(serde_json::json!({
        "client_id": client_id, "client_name": "Example", "redirect_uris": [redirect_uri],
    }))
    .unwrap();
    let consent = core
        .request_oauth_consent(authorization, metadata)
        .await
        .unwrap();
    let decision = core
        .decide_oauth_consent(&dashboard, &consent.binding_token, &consent.id, true)
        .await
        .unwrap();
    let code = url::Url::parse(&decision.redirect_url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == "code")
        .unwrap()
        .1
        .into_owned();
    let exchange = |code: &str, verifier: &str| OAuthTokenRequest {
        grant_type: "authorization_code".into(),
        client_id: client_id.into(),
        code: code.into(),
        redirect_uri: redirect_uri.into(),
        resource: resource.into(),
        code_verifier: verifier.into(),
    };
    assert_eq!(
        core.exchange_oauth_code(&exchange(&code, &"b".repeat(43)))
            .await
            .err()
            .unwrap(),
        crate::management::Error::InvalidGrant
    );
    let token = core
        .exchange_oauth_code(&exchange(&code, &verifier))
        .await
        .unwrap();
    assert_eq!(token.token_type, "Bearer");
    let bearer = format!("Bearer {}", token.access_token);
    let call = |host: &str| {
        let mut request = request("/mcp", Some(("authorization", bearer.as_str())));
        request.headers_mut().insert("host", host.parse().unwrap());
        proxy.handle(request)
    };
    let response = call("app.example.test").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "tools"
    );
    // The approval covers one label only.
    assert_eq!(
        call("other.example.test").await.status(),
        StatusCode::FORBIDDEN
    );

    let approval = core.oauth_approvals(&dashboard).await.unwrap().remove(0);
    core.revoke_oauth_approval(&dashboard, &approval.id)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        call("app.example.test").await.status(),
        StatusCode::UNAUTHORIZED
    );
    stop.cancel();
    running.await.unwrap().unwrap();
    drop(source);
    core.shutdown().await.unwrap();
    upstream.shutdown().await;
}

/// Requests from `ip` answered before the first 429.
async fn admitted(f: &Fixture, ip: u8, host: &str, credential: Option<(&str, &str)>) -> usize {
    let mut count = 0;
    loop {
        let mut request =
            Request::builder()
                .uri("/")
                .header("host", host)
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [192, 0, 2, ip],
                    1234,
                ))));
        if let Some((name, value)) = credential {
            request = request.header(name, value);
        }
        let response = f.proxy.handle(request.body(Body::empty()).unwrap()).await;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            return count;
        }
        count += 1;
        assert!(count <= 10_000, "no limit applied");
    }
}

/// Each route rule and credential is counted against the feature map's per-IP row, through
/// the whole request pipeline. Time is paused, so no bucket refills during a row.
#[tokio::test(start_paused = true)]
async fn each_route_counts_against_its_feature_map_budget() {
    use crate::rate_limit::RateLimitConfig;
    let upstream = Upstream::start(Router::new().fallback(any(|| async { "ok" }))).await;
    let core = RateLimitConfig::default;
    let devkit = RateLimitConfig::devkit;
    let app = "app.example.test";
    type Row<'a> = (
        &'a str,
        fn() -> RateLimitConfig,
        Authorization,
        &'a str,
        Option<(&'a str, &'a str)>,
        usize,
    );
    let rows: Vec<Row> = vec![
        (
            "public, signed in",
            core,
            Authorization::Public,
            app,
            COOKIE,
            256,
        ),
        (
            "public, anonymous",
            core,
            Authorization::Public,
            app,
            None,
            256,
        ),
        (
            "user, signed in",
            core,
            Authorization::User,
            app,
            COOKIE,
            256,
        ),
        ("user, anonymous", core, Authorization::User, app, None, 128),
        (
            "optional-user, signed in",
            core,
            Authorization::OptionalUser,
            app,
            COOKIE,
            256,
        ),
        (
            "optional-user, anonymous",
            core,
            Authorization::OptionalUser,
            app,
            None,
            128,
        ),
        // Authenticated, then denied by the rule.
        (
            "user:bob, alice",
            core,
            Authorization::NamedUser("bob".into()),
            app,
            COOKIE,
            256,
        ),
        ("mcp, bearer", core, Authorization::Mcp, app, BEARER, 256),
        ("mcp, anonymous", core, Authorization::Mcp, app, None, 128),
        (
            "unknown address",
            core,
            Authorization::Public,
            "other.example.test",
            COOKIE,
            128,
        ),
        (
            "devkit user, signed in",
            devkit,
            Authorization::User,
            app,
            COOKIE,
            512,
        ),
        (
            "devkit user, anonymous",
            devkit,
            Authorization::User,
            app,
            None,
            128,
        ),
        (
            "devkit user:alice, signed in",
            devkit,
            Authorization::NamedUser("alice".into()),
            app,
            COOKIE,
            512,
        ),
    ];
    for (name, config, rule, host, credential, expected) in rows {
        let identity = match rule {
            Authorization::Mcp => mcp(Some("alice"), false, "app"),
            _ => user("alice", false),
        };
        let f = Fixture::with_limiter(
            Api::new(identity),
            upstream.backend(),
            rule,
            "/",
            RateLimiter::new(config()),
        );
        assert_eq!(admitted(&f, 1, host, credential).await, expected, "{name}");
        f.shutdown().await;
    }
    upstream.shutdown().await;
}

/// The global row through the proxy: other IPs are refused once it is spent.
#[tokio::test(start_paused = true)]
async fn the_global_budget_spans_ips_through_the_proxy() {
    use crate::rate_limit::RateLimitConfig;
    let upstream = Upstream::start(Router::new().fallback(any(|| async { "ok" }))).await;
    for (name, config, ips, per_ip) in [
        ("core/edge", RateLimitConfig::default(), 4, 256),
        ("devkit", RateLimitConfig::devkit(), 1, 512),
    ] {
        let f = Fixture::with_limiter(
            Api::user("alice", false),
            upstream.backend(),
            Authorization::User,
            "/",
            RateLimiter::new(config),
        );
        for ip in 1..=ips {
            assert_eq!(
                admitted(&f, ip, "app.example.test", COOKIE).await,
                per_ip,
                "{name}"
            );
        }
        assert_eq!(
            admitted(&f, 99, "app.example.test", COOKIE).await,
            0,
            "{name}"
        );
        f.shutdown().await;
    }
    upstream.shutdown().await;
}
