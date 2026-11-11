#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
use futures_util::StreamExt;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use waymark_management::{
    Core, CoreConfig,
    authentication::{AuthenticationPolicy, EncryptionKey},
};
use waymark_protocol::{CallContext, Interconnect, interconnect::*};
struct Session {
    sender: mpsc::Sender<ClientEvent>,
    output: tonic::Streaming<ServerEvent>,
}
impl Session {
    async fn open(
        mut api: waymark_interconnect::InterconnectClient,
        context: CallContext,
        open: Open,
    ) -> (Self, Vec<Route>) {
        let (sender, receiver) = mpsc::channel(8);
        sender
            .send(ClientEvent {
                event: Some(client_event::Event::Open(open)),
            })
            .await
            .unwrap();
        let mut output = api
            .connect(context.request(ReceiverStream::new(receiver)).unwrap())
            .await
            .unwrap()
            .into_inner();
        let Some(server_event::Event::State(state)) = output.next().await.unwrap().unwrap().event
        else {
            panic!("State required");
        };
        (Self { sender, output }, state.routes)
    }
    async fn activity(&mut self, fixture: &Fixture, id: &str, active: bool) {
        self.sender
            .send(ClientEvent {
                event: Some(client_event::Event::Activity(Activity {
                    id: id.into(),
                    active,
                })),
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if fixture
                    .core
                    .registrations(&fixture.admin)
                    .await
                    .unwrap()
                    .iter()
                    .any(|registration| {
                        registration.route.id == id && registration.active == active
                    })
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
struct Fixture {
    core: Core,
    context: CallContext,
    admin: String,
    token: String,
    dashboard: String,
}
impl Fixture {
    async fn new() -> Self {
        let core = Core::in_memory(CoreConfig {
            zone: "example.test".into(),
            hostname: "login.example.test".into(),
        })
        .await
        .unwrap();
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
        let token = login.session_token.unwrap().to_string();
        let dashboard = login.dashboard_token.unwrap().to_string();
        let admin = core.current_user(&dashboard).await.unwrap().id;
        let access_token = core
            .bootstrap_local(
                "core",
                Some(Tunnel {
                    id: "tunnel".into(),
                    token: "connector-only".into(),
                }),
            )
            .await
            .unwrap();
        Self {
            core,
            context: CallContext::with_access_token(access_token.access_token),
            admin,
            token,
            dashboard,
        }
    }
    async fn add(&self, hostname: &str) -> Route {
        self.core
            .add_route(
                self.context
                    .request(AddRouteRequest {
                        hostname: hostname.into(),
                        paths: vec!["/".into()],
                    })
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_inner()
    }
}
#[tokio::test]
async fn websocket_client_preserves_the_interconnect_contract() {
    let f = Fixture::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let stopped = stop.clone();
    let router = waymark_interconnect::router(f.core.clone(), f.core.rate_limiter());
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
        waymark_interconnect::connect_websocket(
            format!("ws://{address}/interconnect"),
            "invalid".into()
        )
        .await
        .is_err()
    );
    let remote = waymark_interconnect::connect_websocket(
        format!("ws://{address}/interconnect"),
        f.context.access_token.clone().unwrap(),
    )
    .await
    .unwrap();
    assert_contract(&f, remote).await;
    stop.cancel();
    f.core.shutdown().await.unwrap();
    task.await.unwrap();
}
#[tokio::test]
async fn generated_client_calls_core_without_a_socket() {
    let f = Fixture::new().await;
    assert_contract(&f, waymark_interconnect::in_process(f.core.clone())).await;
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn direct_calls_preserve_credentials_and_connection_cancellation() {
    let f = Fixture::new().await;
    assert_eq!(
        f.core
            .get_tunnel(f.context.request(()).unwrap())
            .await
            .unwrap()
            .into_inner()
            .token,
        "connector-only"
    );
    let mut api = waymark_interconnect::in_process(f.core.clone());
    for context in [
        CallContext::anonymous(),
        CallContext::with_access_token("invalid"),
    ] {
        assert_eq!(
            api.get_tunnel(context.request(()).unwrap())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unauthenticated
        );
    }
    let (mut session, _) = Session::open(api.clone(), f.context.clone(), Open::default()).await;
    let route = api
        .add_route(
            f.context
                .request(route_input("other.example.test"))
                .unwrap(),
        )
        .await
        .unwrap()
        .into_inner();
    session.activity(&f, &route.id, true).await;
    f.context.cancellation.cancel();
    wait_for_inactive(&f, &route.id).await;
    drop(session);
    f.core.shutdown().await.unwrap();
}

async fn assert_contract(f: &Fixture, mut api: waymark_interconnect::InterconnectClient) {
    assert_eq!(
        api.get_tunnel(f.context.request(()).unwrap())
            .await
            .unwrap()
            .into_inner()
            .token,
        "connector-only"
    );
    let (mut session, routes) =
        Session::open(api.clone(), f.context.clone(), Open::default()).await;
    assert!(routes.is_empty());
    let input = AddRouteRequest {
        hostname: "app.example.test".into(),
        paths: vec!["/".into(), "/tools".into()],
    };
    let route = api
        .add_route(f.context.request(input.clone()).unwrap())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        api.add_route(f.context.request(input).unwrap())
            .await
            .unwrap()
            .into_inner()
            .id,
        route.id
    );
    assert_eq!(
        api.add_route(
            f.context
                .request(AddRouteRequest {
                    hostname: route.hostname.clone(),
                    paths: vec!["/".into()],
                })
                .unwrap()
        )
        .await
        .unwrap_err()
        .code(),
        tonic::Code::AlreadyExists
    );
    let Some(server_event::Event::Changed(accepted)) =
        session.output.next().await.unwrap().unwrap().event
    else {
        panic!("Route change required");
    };
    assert_eq!(accepted, route);
    session.activity(f, &route.id, true).await;
    assert!(
        serde_json::to_value(&route)
            .unwrap()
            .get("active")
            .is_none()
    );
    let dashboard = serde_json::to_value(f.core.registrations(&f.admin).await.unwrap()).unwrap();
    assert_eq!(dashboard[0]["id"], route.id);
    assert_eq!(dashboard[0]["active"], true);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), session.output.next())
            .await
            .is_err()
    );
    let auth = api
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
    assert!(matches!(
        auth.identity,
        Some(authentication::Identity::User(User { admin: true, .. }))
    ));
    assert_eq!(auth.cache_ttl_ms, 1000);
    let second_input = route_input("other.example.test");
    let second_route = api
        .add_route(f.context.request(second_input.clone()).unwrap())
        .await
        .unwrap()
        .into_inner();
    session.activity(f, &second_route.id, true).await;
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
    .unwrap()
    .into_inner();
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
    drop(session);
    wait_for_inactive(f, &second_route.id).await;
    assert_eq!(
        api.add_route(f.context.request(second_input).unwrap())
            .await
            .unwrap()
            .into_inner(),
        second_route
    );
    drop(api);
}
#[tokio::test]
async fn concurrent_matching_creation_returns_one_registration_and_does_not_revert_updates() {
    let f = Fixture::new().await;
    let input = AddRouteRequest {
        hostname: "app.example.test".into(),
        paths: vec!["/".into()],
    };
    let results = futures_util::future::join_all(
        (0..8).map(|_| f.core.add_route(f.context.request(input.clone()).unwrap())),
    )
    .await;
    let routes: Vec<_> = results
        .into_iter()
        .map(|r| r.unwrap().into_inner())
        .collect();
    assert!(routes.iter().all(|r| r == &routes[0]));
    assert_eq!(f.core.registrations(&f.admin).await.unwrap().len(), 1);
    let update = UpdateRouteRequest {
        id: routes[0].id.clone(),
        paths: vec!["/tools".into()],
    };
    let changed = f
        .core
        .update_route(f.context.request(update.clone()).unwrap())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        f.core
            .update_route(f.context.request(update).unwrap())
            .await
            .unwrap()
            .into_inner(),
        changed
    );
    assert_eq!(
        f.core
            .add_route(f.context.request(input).unwrap())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::AlreadyExists
    );
    assert_eq!(
        f.core.registrations(&f.admin).await.unwrap()[0].route,
        changed
    );
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn deletion_rejects_online_and_recently_online_routes_without_waiting() {
    let f = Fixture::new().await;
    let route = f.add("app.example.test").await;
    let (mut session, _) = Session::open(
        waymark_interconnect::in_process(f.core.clone()),
        f.context.clone(),
        Open::default(),
    )
    .await;
    session.activity(&f, &route.id, true).await;
    tokio::time::pause();
    // Keep virtual time from auto-advancing while SQLite replies from its worker thread.
    let running = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    assert_eq!(
        f.core
            .delete_registration(&f.admin, &route.id)
            .await
            .unwrap_err()
            .reason,
        "route_active"
    );
    session.activity(&f, &route.id, false).await;
    let before = tokio::time::Instant::now();
    assert_eq!(
        f.core
            .delete_registration(&f.admin, &route.id)
            .await
            .unwrap_err()
            .reason,
        "route_recently_online"
    );
    assert_eq!(tokio::time::Instant::now(), before);
    tokio::time::advance(Duration::from_millis(2999)).await;
    assert_eq!(
        f.core
            .delete_registration(&f.admin, &route.id)
            .await
            .unwrap_err()
            .reason,
        "route_recently_online"
    );
    // A new online/offline transition starts a new full three-second window.
    session.activity(&f, &route.id, true).await;
    session.activity(&f, &route.id, false).await;
    tokio::time::advance(Duration::from_millis(2999)).await;
    assert_eq!(
        f.core
            .delete_registration(&f.admin, &route.id)
            .await
            .unwrap_err()
            .reason,
        "route_recently_online"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    let before = tokio::time::Instant::now();
    f.core
        .delete_registration(&f.admin, &route.id)
        .await
        .unwrap();
    assert_eq!(tokio::time::Instant::now(), before);
    assert!(f.core.registrations(&f.admin).await.unwrap().is_empty());
    let later = f.add("app.example.test").await;
    assert_ne!(later.id, route.id);
    f.core.shutdown().await.unwrap();
    running.abort();
}

#[tokio::test]
async fn deletion_after_disconnect_requires_three_seconds_offline() {
    let f = Fixture::new().await;
    let route = f.add("app.example.test").await;
    let (session, _) = Session::open(
        waymark_interconnect::in_process(f.core.clone()),
        f.context.clone(),
        Open {
            active_ids: vec![route.id.clone()],
        },
    )
    .await;
    drop(session);
    wait_for_inactive(&f, &route.id).await;
    tokio::time::pause();
    let running = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    assert_eq!(
        f.core
            .delete_registration(&f.admin, &route.id)
            .await
            .unwrap_err()
            .reason,
        "route_recently_online"
    );
    tokio::time::advance(Duration::from_secs(3)).await;
    f.core
        .delete_registration(&f.admin, &route.id)
        .await
        .unwrap();
    f.core.shutdown().await.unwrap();
    running.abort();
}

#[tokio::test]
async fn reconnect_replaces_activity_and_recovers_only_current_routes() {
    let f = Fixture::new().await;
    let route = f.add("app.example.test").await;
    let (old, _) = Session::open(
        waymark_interconnect::in_process(f.core.clone()),
        f.context.clone(),
        Open {
            active_ids: vec![route.id.clone()],
        },
    )
    .await;
    assert!(f.core.registrations(&f.admin).await.unwrap()[0].active);
    let (new, snapshot) = Session::open(
        waymark_interconnect::in_process(f.core.clone()),
        f.context.clone(),
        Open::default(),
    )
    .await;
    assert_eq!(snapshot[0].id, route.id);
    assert!(!f.core.registrations(&f.admin).await.unwrap()[0].active);
    drop(old);
    tokio::task::yield_now().await;
    let changed = f
        .core
        .update_route(
            f.context
                .request(UpdateRouteRequest {
                    id: route.id.clone(),
                    paths: vec!["/new".into()],
                })
                .unwrap(),
        )
        .await
        .unwrap()
        .into_inner();
    assert_eq!(changed.hostname, route.hostname);
    assert_eq!(changed.paths, ["/new"]);
    drop(new);
    f.core.shutdown().await.unwrap();
}

fn route_input(hostname: &str) -> AddRouteRequest {
    AddRouteRequest {
        hostname: hostname.into(),
        paths: vec!["/".into()],
    }
}
async fn wait_for_inactive(f: &Fixture, id: &str) {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let domains = f.core.registrations(&f.admin).await.unwrap();
            let record = domains
                .iter()
                .find(|d| d.route.id == id)
                .expect("registration retained");
            if !record.active {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn registration_and_updates_do_not_require_a_session() {
    let f = Fixture::new().await;
    let input = route_input("app.example.test");
    let route = f
        .core
        .add_route(f.context.request(input.clone()).unwrap())
        .await
        .unwrap()
        .into_inner();
    assert!(!f.core.registrations(&f.admin).await.unwrap()[0].active);
    assert_eq!(
        f.core
            .add_route(f.context.request(input).unwrap())
            .await
            .unwrap()
            .into_inner(),
        route
    );
    let changed = f
        .core
        .update_route(
            f.context
                .request(UpdateRouteRequest {
                    id: route.id,
                    paths: vec!["/tools".into()],
                })
                .unwrap(),
        )
        .await
        .unwrap()
        .into_inner();
    assert_eq!(changed.paths, ["/tools"]);
    f.core.shutdown().await.unwrap();
}
#[tokio::test]
async fn disconnect_retains_registrations_and_reconnect_reuses_them() {
    let f = Fixture::new().await;
    let route = f.add("app.example.test").await;
    let (session, _) = Session::open(
        waymark_interconnect::in_process(f.core.clone()),
        f.context.clone(),
        Open {
            active_ids: vec![route.id.clone()],
        },
    )
    .await;
    assert!(f.core.registrations(&f.admin).await.unwrap()[0].active);
    drop(session);
    wait_for_inactive(&f, &route.id).await;
    let (_next, state) = Session::open(
        waymark_interconnect::in_process(f.core.clone()),
        f.context.clone(),
        Open::default(),
    )
    .await;
    assert_eq!(state.as_slice(), std::slice::from_ref(&route));
    assert_eq!(f.add("app.example.test").await, route);
    f.core.shutdown().await.unwrap();
}
#[tokio::test]
async fn replacement_retains_routes_and_old_cleanup_cannot_change_new_activity() {
    let f = Fixture::new().await;
    let original = f.add("app.example.test").await;
    let (old, _) = Session::open(
        waymark_interconnect::in_process(f.core.clone()),
        f.context.clone(),
        Open::default(),
    )
    .await;
    let (mut current, state) = Session::open(
        waymark_interconnect::in_process(f.core.clone()),
        f.context.clone(),
        Open {
            active_ids: vec![original.id.clone()],
        },
    )
    .await;
    assert_eq!(state.as_slice(), std::slice::from_ref(&original));
    drop(old);
    current.activity(&f, &original.id, false).await;
    current.activity(&f, &original.id, true).await;
    let domains = f.core.registrations(&f.admin).await.unwrap();
    assert_eq!(domains.len(), 1);
    assert_eq!(domains[0].route, original);
    assert!(domains[0].active);
    drop(current);
    wait_for_inactive(&f, &original.id).await;
    f.core.shutdown().await.unwrap();
}
