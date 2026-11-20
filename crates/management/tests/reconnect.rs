#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
use axum::{
    body::{Body, to_bytes},
    extract::Request,
    middleware::{self, Next},
    response::Response,
};
use http::header;
use sea_orm::{ConnectionTrait, Database};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use waymark_interconnect::installation::Installation;
use waymark_management::{
    Core, CoreConfig,
    authentication::{AuthenticationPolicy, EncryptionKey},
};
use waymark_protocol::CoreAuthentication;

fn directory() -> tempfile::TempDir {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/edge-start/reconnect");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::tempdir_in(root).unwrap()
}

/// Core with its database at `db_path`, and an administrator's dashboard session.
async fn open_core(db_path: &std::path::Path) -> (Core, String) {
    let core = Core::open(
        CoreConfig {
            zone: "example.test".into(),
            hostname: "login.example.test".into(),
        },
        db_path,
    )
    .await
    .unwrap();
    let account = core
        .initialize_authentication(
            EncryptionKey::new([31; 32]),
            AuthenticationPolicy::default(),
        )
        .await
        .unwrap()
        .unwrap();
    let session = core
        .sign_in("admin", &account.password, None)
        .await
        .unwrap()
        .dashboard_token
        .unwrap();
    (core, session.to_string())
}

/// Requests served by [`router`] on each Interconnect path.
#[derive(Clone, Default)]
struct Requests {
    upgrades: Arc<AtomicUsize>,
    refreshes: Arc<AtomicUsize>,
}

/// Core's HTTP and Interconnect routes as reached through `origin`, counting `requests`.
fn router(core: &Core, origin: String, requests: Requests) -> axum::Router {
    waymark_management::http::router(core.clone())
        .merge(waymark_interconnect::router(
            core.clone(),
            core.rate_limiter(),
        ))
        .layer(middleware::from_fn(
            move |mut request: Request, next: Next| {
                let requests = requests.clone();
                let origin = origin.clone();
                async move {
                    let path = request.uri().path().to_owned();
                    if path == "/interconnect" {
                        requests.upgrades.fetch_add(1, Ordering::SeqCst);
                    }
                    if path == "/interconnect/refresh" {
                        requests.refreshes.fetch_add(1, Ordering::SeqCst);
                    }
                    request
                        .headers_mut()
                        .insert(header::HOST, "login.example.test".parse().unwrap());
                    let response = next.run(request).await;
                    if path != "/interconnect/install" {
                        return response;
                    }
                    let (mut parts, body) = response.into_parts();
                    let mut value: Value =
                        serde_json::from_slice(&to_bytes(body, 16384).await.unwrap()).unwrap();
                    value["url"] = value["url"]
                        .as_str()
                        .unwrap()
                        .replace("https://login.example.test", &origin)
                        .into();
                    parts.headers.remove(header::CONTENT_LENGTH);
                    Response::from_parts(parts, Body::from(serde_json::to_vec(&value).unwrap()))
                }
            },
        ))
}

/// Install a client at `state_path` through Core's approval flow.
async fn install(core: &Core, session: &str, origin: &str, state_path: &std::path::Path) -> String {
    let mut installation = Installation::open(origin, state_path).unwrap();
    let url = installation.approval_url().await.unwrap().unwrap();
    let id = url.split("id=").nth(1).unwrap().to_owned();
    core.decide_installation(session, &id, true, Some("Edge reconnect test"))
        .await
        .unwrap();
    assert!(installation.confirm().await.unwrap());
    installation.access_token().await.unwrap();
    id
}

fn read_state(path: &std::path::Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Write a state file readable only by its owner, as the client requires.
fn write_state(path: &std::path::Path, state: &Value) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, serde_json::to_vec(state).unwrap()).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[tokio::test]
async fn a_transport_reconnect_refreshes_credentials_without_replacing_a_healthy_connection() {
    let dir = directory();
    let db_path = dir.path().join("core.sqlite");
    let state_path = dir.path().join("edge.json");
    let (core, session) = open_core(&db_path).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", relay.local_addr().unwrap());
    let (disconnect, _) = tokio::sync::watch::channel(0u64);
    let disconnect_connections = disconnect.clone();
    let relay_task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (mut incoming, _) = relay.accept().await.unwrap();
            let mut disconnected = disconnect_connections.subscribe();
            connections.spawn(async move {
                let mut outgoing = tokio::net::TcpStream::connect(upstream).await.unwrap();
                tokio::select! {
                    _ = disconnected.changed() => (),
                    _ = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing) => (),
                }
            });
        }
    });
    let requests = Requests::default();
    let upgrades = requests.upgrades.clone();
    let refreshes = requests.refreshes.clone();
    let router = router(&core, origin.clone(), requests);
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let id = install(&core, &session, &origin, &state_path).await;
    let id = id.as_str();
    // Reach the client's renewal margin shortly, while Core's original token remains valid.
    let mut saved: Value = serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    saved["access"]["expires_at"] = (OffsetDateTime::now_utc() + time::Duration::seconds(302))
        .format(&Rfc3339)
        .unwrap()
        .into();
    std::fs::write(&state_path, serde_json::to_vec(&saved).unwrap()).unwrap();
    let (mut api, _) =
        waymark_interconnect::connect_installation(Installation::load(&state_path).unwrap())
            .await
            .unwrap();
    let sso = || {
        tonic::Request::new(waymark_protocol::Token {
            token: "unknown".into(),
        })
    };
    assert_eq!(
        api.authenticate(sso()).await.unwrap_err().message(),
        "token_invalid"
    );
    let db = Database::connect(format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    db.execute_unprepared("UPDATE access_tokens SET expires_at=0")
        .await
        .unwrap();
    db.close().await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        api.authenticate(sso()).await.unwrap_err().message(),
        "token_invalid"
    );
    assert_eq!(upgrades.load(Ordering::SeqCst), 1);
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
    disconnect.send_modify(|generation| *generation += 1);
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if api.authenticate(sso()).await.unwrap_err().message() == "token_invalid"
                && upgrades.load(Ordering::SeqCst) > 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(refreshes.load(Ordering::SeqCst), 2);
    let rotated: Value = serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    assert!(saved["refresh_token"] != rotated["refresh_token"]);
    assert!(rotated["request_id"].is_null());
    assert_eq!(rotated["client_id"], json!(id));
    core.revoke_installation(&core.current_user(&session).await.unwrap().id, id)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if api.authenticate(sso()).await.unwrap_err().code() == tonic::Code::Unauthenticated {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    drop(api);
    relay_task.abort();
    let _ = relay_task.await;
    server.abort();
    let _ = server.await;
    core.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_client_dials_only_a_core_that_proves_its_installation_secret() {
    let dir = directory();
    let db_path = dir.path().join("core.sqlite");
    let state_path = dir.path().join("edge.json");
    let (core, session) = open_core(&db_path).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let requests = Requests::default();
    let router = router(&core, origin.clone(), requests.clone());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let client_id = install(&core, &session, &origin, &state_path).await;
    let secret = core.installation_secret(&client_id).unwrap();
    assert_eq!(read_state(&state_path)["installation_secret"], secret);
    let sso = || {
        tonic::Request::new(waymark_protocol::Token {
            token: "unknown".into(),
        })
    };
    // A dropped channel releases its state file lock in the background, so each case gets a copy.
    let connect = |state: &Value, name: &str| {
        let path = dir.path().join(name);
        write_state(&path, state);
        async move {
            let api =
                waymark_interconnect::connect_installation(Installation::load(&path).unwrap())
                    .await
                    .unwrap()
                    .0;
            (api, path)
        }
    };
    let counts = || {
        (
            requests.refreshes.load(Ordering::SeqCst),
            requests.upgrades.load(Ordering::SeqCst),
        )
    };

    // A record saved before Core issued installation secrets refreshes to pin one.
    let mut legacy = read_state(&state_path);
    legacy
        .as_object_mut()
        .unwrap()
        .remove("installation_secret");
    let (refreshes, upgrades) = counts();
    let (mut api, legacy_path) = connect(&legacy, "legacy.json").await;
    assert_eq!(
        api.authenticate(sso()).await.unwrap_err().message(),
        "token_invalid"
    );
    assert_eq!(counts(), (refreshes + 1, upgrades + 1));
    let pinned = read_state(&legacy_path);
    assert_eq!(pinned["installation_secret"], secret);
    drop(api);

    // A server that cannot answer the Core challenge is refused and never dialed again.
    let mut other = pinned.clone();
    other["installation_secret"] = "another Core's secret".into();
    let (refreshes, upgrades) = counts();
    let (mut api, _) = connect(&other, "other.json").await;
    for _ in 0..2 {
        let refused = api.authenticate(sso()).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::Unavailable);
        assert_eq!(refused.message(), "core_authentication_failed");
    }
    assert_eq!(counts(), (refreshes, upgrades + 1));
    drop(api);

    // A refresh that issues a different installation secret is refused before any dial.
    other["access"]["expires_at"] = OffsetDateTime::now_utc().format(&Rfc3339).unwrap().into();
    let other_path = dir.path().join("rotated.json");
    write_state(&other_path, &other);
    let (refreshes, upgrades) = counts();
    let refused =
        waymark_interconnect::connect_installation(Installation::load(&other_path).unwrap())
            .await
            .unwrap_err();
    assert_eq!(
        refused.reason,
        waymark_interconnect::installation::Error::CoreAuthenticationFailed.to_string()
    );
    assert_eq!(counts(), (refreshes + 1, upgrades));
    assert_eq!(
        read_state(&other_path)["installation_secret"],
        "another Core's secret"
    );

    server.abort();
    let _ = server.await;
    core.shutdown().await.unwrap();
}
