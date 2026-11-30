use crate::LoginParts;
#[allow(dead_code)]
use crate::cloudflare_support;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use waymark::management::{
    AssignedTunnel, Core,
    authentication::{AuthenticationPolicy, EncryptionKey},
};
use waymark::protocol::{CallContext, CoreAuthentication, Interconnect, *};

/// A client's `Connect` stream: each send reports the client's active labels.
struct Session {
    sender: mpsc::Sender<Labels>,
    call: tokio::task::JoinHandle<Result<tonic::Response<()>, tonic::Status>>,
}
impl Session {
    fn open(mut api: waymark::interconnect::RpcClient, context: &CallContext) -> Self {
        let (sender, receiver) = mpsc::channel(8);
        let request = context.request(ReceiverStream::new(receiver)).unwrap();
        let call = tokio::spawn(async move { api.connect(request).await });
        Self { sender, call }
    }
    async fn report(&self, labels: &[&str]) {
        self.sender
            .send(Labels {
                labels: labels.iter().map(|l| (*l).to_owned()).collect(),
            })
            .await
            .unwrap();
    }
}

struct Fixture {
    core: Core,
    /// Core's own installation.
    context: CallContext,
    client_id: String,
    /// Dashboard token of an administrator session.
    admin: String,
    token: String,
    dashboard: String,
    remote: cloudflare_support::Remote,
}
/// An installed Edge installation.
struct Edge {
    client_id: String,
    context: CallContext,
    /// The latest refresh token, after one rotation.
    refresh_token: String,
}
impl Fixture {
    async fn new() -> Self {
        let remote = cloudflare_support::Remote::start().await;
        let core = cloudflare_support::management(None).await;
        let password = core
            .initialize_authentication(
                EncryptionKey::new([42; 32]),
                AuthenticationPolicy::default(),
            )
            .await
            .unwrap()
            .unwrap()
            .password;
        let login = core.sign_in("admin", &password, None).await.unwrap();
        let token = login.session_token().to_string();
        let dashboard = login.dashboard_token().to_string();
        // A separate session, so tests that log out `token` keep administering.
        let admin = core
            .sign_in("admin", &password, None)
            .await
            .unwrap()
            .dashboard_token()
            .to_string();
        let access_token = core
            .bootstrap_local(
                "core",
                Some(AssignedTunnel {
                    id: "tunnel".into(),
                    token: "connector-only".into(),
                }),
            )
            .await
            .unwrap();
        core.start_cloudflare(cloudflare_support::config(), remote.client.clone())
            .await
            .unwrap();
        Self {
            core,
            context: CallContext::with_access_token(access_token.access_token),
            client_id: access_token.installation_id,
            admin,
            token,
            dashboard,
            remote,
        }
    }
    /// Install and approve an Edge client; return its Interconnect context.
    async fn edge(&self, name: &str) -> CallContext {
        self.install_edge(name).await.context
    }
    /// Install, approve and confirm an Edge client, then refresh its tokens once.
    async fn install_edge(&self, name: &str) -> Edge {
        let issued = self.core.install().await.unwrap();
        self.core
            .decide_installation(&self.dashboard, issued.id.as_str(), true, Some(name))
            .await
            .unwrap();
        let confirmation = self
            .core
            .confirm_installation(issued.installation_token.as_str())
            .await
            .unwrap()
            .unwrap();
        let refreshed = self
            .core
            .refresh_installation(confirmation.refresh_token.as_str(), name)
            .await
            .unwrap();
        Edge {
            client_id: confirmation.client_id.as_str().into(),
            context: CallContext::with_access_token(refreshed.access_token.as_str()),
            refresh_token: refreshed.refresh_token.as_str().into(),
        }
    }
    async fn add(&self, context: &CallContext, label: &str) -> Result<(), tonic::Status> {
        self.core
            .add_route(context.request(route(label)).unwrap())
            .await
            .map(|_| ())
    }
    async fn route(&self, hostname: &str) -> Option<waymark::management::RouteDetails> {
        self.core
            .routes(&self.admin)
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.hostname == hostname)
    }
    async fn wait_connected(&self, client_id: &str, connected: bool) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while self
                .core
                .installation(&self.dashboard, client_id)
                .await
                .unwrap()
                .connected
                != connected
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    /// Why Core refuses to delete the installation.
    async fn deletion_refusal(&self, client_id: &str) -> &'static str {
        self.core
            .delete_installation(&self.admin, client_id, false)
            .await
            .unwrap_err()
            .code()
    }
    async fn wait_active(&self, hostname: &str, active: bool) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while self.route(hostname).await.map(|r| r.active) != Some(active) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
fn route(label: &str) -> Route {
    Route {
        label: label.into(),
    }
}

#[tokio::test]
async fn websocket_client_preserves_the_interconnect_contract() {
    let f = Fixture::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let stopped = stop.clone();
    let router = waymark::interconnect::router(f.core.clone(), f.core.rate_limiter());
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(stopped.cancelled_owned())
        .await
        .unwrap();
    });
    assert!(
        waymark::interconnect::connect_websocket(
            format!("ws://{address}/interconnect"),
            "invalid".into(),
            "invalid".into(),
        )
        .await
        .is_err()
    );
    let dial = || {
        waymark::interconnect::connect_websocket(
            format!("ws://{address}/interconnect"),
            f.context.access_token.clone().unwrap(),
            f.core.installation_secret(&f.client_id).unwrap(),
        )
    };
    let remote = dial().await.unwrap();
    f.wait_connected(&f.client_id, true).await;
    let reports = Session::open(remote.clone(), &f.context);
    reports.report(&[]).await;
    drop(reports.sender);
    reports.call.await.unwrap().unwrap();
    f.wait_connected(&f.client_id, true).await;
    let old_session = Session::open(remote.clone(), &f.context);
    old_session.report(&[]).await;
    let replacement = dial().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), old_session.call)
        .await
        .unwrap();
    let mut old = remote;
    let refused = old
        .authenticate(Token {
            token: f.token.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable);
    f.wait_connected(&f.client_id, true).await;
    drop(replacement);
    f.wait_connected(&f.client_id, false).await;
    assert_contract(&f, dial().await.unwrap()).await;
    stop.cancel();
    f.core.shutdown().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn generated_client_calls_core_without_a_socket() {
    let f = Fixture::new().await;
    assert_contract(&f, waymark::interconnect::in_process(f.core.clone())).await;
    f.core.shutdown().await.unwrap();
}

async fn assert_contract(f: &Fixture, mut api: waymark::interconnect::RpcClient) {
    let tunnel = api
        .get_tunnel(f.context.request(()).unwrap())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(tunnel.token, "connector-only");
    // Adding the same label again changes nothing.
    for _ in 0..2 {
        api.add_route(f.context.request(route("app")).unwrap())
            .await
            .unwrap();
    }
    assert_eq!(f.core.routes(&f.admin).await.unwrap().len(), 1);
    let session = Session::open(api.clone(), &f.context);
    session.report(&["app"]).await;
    f.wait_active("app.example.test", true).await;
    let user = api
        .authenticate(
            f.context
                .request(Token {
                    token: f.token.clone(),
                })
                .unwrap(),
        )
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        user.identity,
        Some(authentication::Identity::User(User {
            name: "admin".into(),
            admin: true,
        }))
    );
    assert!(user.expires_at.is_some());
    // The dashboard cookie never leaves the management hostname, so proxies never present it.
    assert_eq!(
        api.authenticate(
            f.context
                .request(Token {
                    token: f.dashboard.clone()
                })
                .unwrap()
        )
        .await
        .unwrap_err()
        .code(),
        tonic::Code::Unauthenticated
    );
    api.logout(
        f.context
            .request(Token {
                token: f.token.clone(),
            })
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        api.authenticate(
            f.context
                .request(Token {
                    token: f.token.clone()
                })
                .unwrap()
        )
        .await
        .unwrap_err()
        .code(),
        tonic::Code::Unauthenticated
    );
    // Closing the stream ends the session; the route stays.
    drop(session.sender);
    session.call.await.unwrap().unwrap();
    f.wait_active("app.example.test", false).await;
}

#[tokio::test]
async fn direct_calls_require_client_credentials() {
    let f = Fixture::new().await;
    for context in [
        CallContext::anonymous(),
        CallContext::with_access_token("invalid"),
    ] {
        assert_eq!(
            f.core
                .get_tunnel(context.request(()).unwrap())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
        assert_eq!(
            f.add(&context, "app").await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
    }
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn labels_are_validated_and_the_management_label_is_reserved() {
    let f = Fixture::new().await;
    for (label, reason) in [
        ("login", "label_reserved"),
        ("app.example", ""),
        ("", ""),
        ("*", ""),
    ] {
        let status = f.add(&f.context, label).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{label}");
        if !reason.is_empty() {
            assert!(status.message().contains(reason), "{}", status.message());
        }
    }
    assert!(f.core.routes(&f.admin).await.unwrap().is_empty());
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn first_client_keeps_its_label_and_core_takes_any_label() {
    let f = Fixture::new().await;
    let first = f.edge("first").await;
    let second = f.edge("second").await;
    f.add(&first, "app").await.unwrap();
    f.add(&first, "app").await.unwrap();
    let used = f.add(&second, "app").await.unwrap_err();
    assert_eq!(used.code(), tonic::Code::AlreadyExists);
    assert!(used.message().contains("label_used"));
    let owner = f.route("app.example.test").await.unwrap();
    // Core's route wins over an Edge, and an Edge cannot take it back.
    f.add(&f.context, "app").await.unwrap();
    let taken = f.route("app.example.test").await.unwrap();
    assert_eq!(taken.id, owner.id);
    assert_ne!(taken.client_id, owner.client_id);
    let kept = f.add(&first, "app").await.unwrap_err();
    assert_eq!(kept.code(), tonic::Code::AlreadyExists);
    assert!(kept.message().contains("label_used_by_core"));
    assert_eq!(f.core.routes(&f.admin).await.unwrap().len(), 1);
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn activity_follows_the_latest_report_of_the_current_session() {
    let f = Fixture::new().await;
    f.add(&f.context, "app").await.unwrap();
    f.add(&f.context, "other").await.unwrap();
    let api = waymark::interconnect::in_process(f.core.clone());
    let old = Session::open(api.clone(), &f.context);
    old.report(&["app", "other"]).await;
    f.wait_active("other.example.test", true).await;
    old.report(&["app"]).await;
    f.wait_active("other.example.test", false).await;
    assert!(f.route("app.example.test").await.unwrap().active);
    // A new session replaces the old one; the old stream's end cannot change it.
    let current = Session::open(api, &f.context);
    assert_eq!(
        old.call.await.unwrap().unwrap_err().code(),
        tonic::Code::Aborted
    );
    current.report(&["other"]).await;
    f.wait_active("other.example.test", true).await;
    assert!(!f.route("app.example.test").await.unwrap().active);
    drop(old.sender);
    tokio::task::yield_now().await;
    assert!(f.route("other.example.test").await.unwrap().active);
    // Cancelling the connection ends the session.
    f.context.cancellation.cancel();
    f.wait_active("other.example.test", false).await;
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_lost_transport_starts_the_offline_window() {
    let f = Fixture::new().await;
    let edge = f.edge("edge").await;
    f.add(&edge, "app").await.unwrap();
    let id = f.route("app.example.test").await.unwrap().id;
    let session = Session::open(waymark::interconnect::in_process(f.core.clone()), &edge);
    session.report(&["app"]).await;
    f.wait_active("app.example.test", true).await;
    edge.cancellation.cancel();
    assert!(session.call.await.unwrap().is_err());
    f.wait_active("app.example.test", false).await;
    tokio::time::sleep(Duration::from_millis(3100)).await;
    f.core.delete_route(&f.admin, &id, false).await.unwrap();
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn deletion_requires_three_seconds_offline() {
    let f = Fixture::new().await;
    f.add(&f.context, "app").await.unwrap();
    let id = f.route("app.example.test").await.unwrap().id;
    let session = Session::open(
        waymark::interconnect::in_process(f.core.clone()),
        &f.context,
    );
    session.report(&["app"]).await;
    f.wait_active("app.example.test", true).await;
    tokio::time::pause();
    // Keep virtual time from auto-advancing while SQLite replies from its worker thread.
    let running = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let reason = |f: &Fixture| {
        let core = f.core.clone();
        let admin = f.admin.clone();
        let id = id.clone();
        async move {
            core.delete_route(&admin, &id, false)
                .await
                .unwrap_err()
                .code()
        }
    };
    assert_eq!(reason(&f).await, "route_active");
    session.report(&[]).await;
    f.wait_active("app.example.test", false).await;
    assert_eq!(reason(&f).await, "route_recently_online");
    tokio::time::advance(Duration::from_millis(2999)).await;
    assert_eq!(reason(&f).await, "route_recently_online");
    // A new online/offline transition starts a new full window.
    session.report(&["app"]).await;
    f.wait_active("app.example.test", true).await;
    drop(session);
    f.wait_active("app.example.test", false).await;
    tokio::time::advance(Duration::from_millis(2999)).await;
    assert_eq!(reason(&f).await, "route_recently_online");
    tokio::time::advance(Duration::from_millis(1)).await;
    f.core.delete_route(&f.admin, &id, false).await.unwrap();
    assert!(f.core.routes(&f.admin).await.unwrap().is_empty());
    f.core.shutdown().await.unwrap();
    running.abort();
}

/// Wait in real time, as the virtual clock may be paused, until the fake Cloudflare matches.
async fn wait_remote(
    remote: &cloudflare_support::Remote,
    done: impl Fn(&cloudflare_support::RemoteState) -> bool,
) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !done(&*remote.state.lock().await) {
        assert!(std::time::Instant::now() < deadline, "Cloudflare state");
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn installation_details_report_the_session_and_cores_installation() {
    let f = Fixture::new().await;
    let edge = f.install_edge("edge").await;
    let installations = f.core.list_installations(&f.dashboard).await.unwrap();
    let used_by_core: Vec<_> = installations
        .iter()
        .filter(|installation| installation.used_by_core)
        .collect();
    assert_eq!(used_by_core.len(), 1);
    assert_ne!(used_by_core[0].id, edge.client_id);
    assert!(
        installations
            .iter()
            .all(|installation| !installation.connected)
    );
    let session = Session::open(
        waymark::interconnect::in_process(f.core.clone()),
        &edge.context,
    );
    f.wait_connected(&edge.client_id, true).await;
    drop(session.sender);
    session.call.await.unwrap().unwrap();
    f.wait_connected(&edge.client_id, false).await;
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn installation_deletion_requires_three_seconds_disconnected() {
    let f = Fixture::new().await;
    let edge = f.install_edge("edge").await;
    let api = waymark::interconnect::in_process(f.core.clone());
    let session = Session::open(api.clone(), &edge.context);
    f.wait_connected(&edge.client_id, true).await;
    tokio::time::pause();
    // Keep virtual time from auto-advancing while SQLite replies from its worker thread.
    let running = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    assert_eq!(
        f.deletion_refusal(&edge.client_id).await,
        "installation_connected"
    );
    drop(session.sender);
    session.call.await.unwrap().unwrap();
    f.wait_connected(&edge.client_id, false).await;
    assert_eq!(
        f.deletion_refusal(&edge.client_id).await,
        "installation_recently_connected"
    );
    tokio::time::advance(Duration::from_millis(2999)).await;
    assert_eq!(
        f.deletion_refusal(&edge.client_id).await,
        "installation_recently_connected"
    );
    // A new session starts a new full window.
    let session = Session::open(api, &edge.context);
    f.wait_connected(&edge.client_id, true).await;
    drop(session.sender);
    session.call.await.unwrap().unwrap();
    f.wait_connected(&edge.client_id, false).await;
    tokio::time::advance(Duration::from_millis(2999)).await;
    assert_eq!(
        f.deletion_refusal(&edge.client_id).await,
        "installation_recently_connected"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    f.core
        .delete_installation(&f.admin, &edge.client_id, false)
        .await
        .unwrap();
    let unknown = f.core.installation(&f.dashboard, &edge.client_id).await;
    assert_eq!(
        unknown.err().expect("deleted").code(),
        "installation_unknown"
    );
    f.core.shutdown().await.unwrap();
    running.abort();
}

#[tokio::test]
async fn installation_deletion_needs_its_routes_deleted_and_removes_its_tunnel() {
    let f = Fixture::new().await;
    let edge = f.install_edge("edge").await;
    f.add(&edge.context, "app").await.unwrap();
    let tunnel = format!("waymark-{}", edge.client_id);
    assert!(
        f.remote
            .state
            .lock()
            .await
            .tunnels
            .iter()
            .any(|t| t["name"] == tunnel),
        "adding a route assigns a tunnel"
    );
    let pending = f.core.install().await.unwrap();
    let core_installations: Vec<_> = f
        .core
        .list_installations(&f.dashboard)
        .await
        .unwrap()
        .into_iter()
        .filter(|installation| installation.used_by_core)
        .collect();
    assert_eq!(core_installations.len(), 1);
    tokio::time::pause();
    // Keep virtual time from auto-advancing while SQLite replies from its worker thread.
    let running = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    // Past the window that starts with Core.
    tokio::time::advance(Duration::from_secs(3)).await;
    assert_eq!(
        f.deletion_refusal(&core_installations[0].id).await,
        "installation_used_by_core"
    );
    assert_eq!(
        f.deletion_refusal(pending.id.as_str()).await,
        "installation_not_installed"
    );
    let missing = f.core.delete_installation(&f.admin, "missing", false).await;
    assert_eq!(
        missing.unwrap_err(),
        waymark::management::Error::InstallationUnknown
    );
    assert_eq!(
        f.deletion_refusal(&edge.client_id).await,
        "installation_has_routes"
    );
    let route = f.route("app.example.test").await.unwrap();
    f.core
        .delete_route(&f.admin, &route.id, false)
        .await
        .unwrap();
    // Cloudflare refuses to delete a tunnel while its connector is attached.
    f.remote.state.lock().await.connector_attached = true;
    f.core
        .delete_installation(&f.admin, &edge.client_id, false)
        .await
        .unwrap();
    assert_eq!(
        f.add(&edge.context, "other").await.unwrap_err().code(),
        tonic::Code::Unauthenticated
    );
    let refresh = f
        .core
        .refresh_installation(&edge.refresh_token, "after-deletion")
        .await;
    assert_eq!(refresh.unwrap_err().code(), "refresh_token_invalid");
    // The label is free for another client.
    let next = f.edge("next").await;
    f.add(&next, "app").await.unwrap();
    wait_remote(&f.remote, |remote| remote.tunnel_deletes == 1).await;
    assert!(
        f.remote
            .state
            .lock()
            .await
            .tunnels
            .iter()
            .any(|t| t["name"] == tunnel),
        "the refused deletion keeps the tunnel"
    );
    f.remote.state.lock().await.connector_attached = false;
    tokio::time::advance(Duration::from_secs(2)).await;
    wait_remote(&f.remote, |remote| {
        !remote.tunnels.iter().any(|t| t["name"] == tunnel)
    })
    .await;
    let remote = f.remote.state.lock().await;
    assert_eq!(remote.tunnel_deletes, 2);
    assert_eq!(remote.tunnels.len(), 1, "the next client keeps its tunnel");
    drop(remote);
    f.core.shutdown().await.unwrap();
    running.abort();
}
