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

#[tokio::test]
async fn a_transport_reconnect_refreshes_credentials_without_replacing_a_healthy_connection() {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/edge-start/reconnect");
    std::fs::create_dir_all(&root).unwrap();
    let dir = tempfile::tempdir_in(root).unwrap();
    let db_path = dir.path().join("core.sqlite");
    let state_path = dir.path().join("edge.json");
    let core = Core::open(
        CoreConfig {
            zone: "example.test".into(),
            hostname: "login.example.test".into(),
        },
        &db_path,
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
    let upgrades = Arc::new(AtomicUsize::new(0));
    let refreshes = Arc::new(AtomicUsize::new(0));
    let count_upgrades = upgrades.clone();
    let count_refreshes = refreshes.clone();
    let address = origin.clone();
    let router = waymark_management::http::router(core.clone())
        .merge(waymark_interconnect::router(
            core.clone(),
            core.rate_limiter(),
        ))
        .layer(middleware::from_fn(
            move |mut request: Request, next: Next| {
                let upgrades = count_upgrades.clone();
                let refreshes = count_refreshes.clone();
                let origin = address.clone();
                async move {
                    let path = request.uri().path().to_owned();
                    if path == "/interconnect" {
                        upgrades.fetch_add(1, Ordering::SeqCst);
                    }
                    if path == "/interconnect/refresh" {
                        refreshes.fetch_add(1, Ordering::SeqCst);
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
        ));
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let mut installation = Installation::open(&origin, &state_path).unwrap();
    let url = installation.approval_url().await.unwrap().unwrap();
    let id = url.split("id=").nth(1).unwrap();
    core.decide_installation(&session, id, true, Some("Edge reconnect test"), "approve")
        .await
        .unwrap();
    assert!(installation.confirm().await.unwrap());
    installation.access_token().await.unwrap();
    drop(installation);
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
