#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
#![cfg(unix)]
use axum::{
    extract::Request,
    middleware::{self, Next},
};
use serde_json::json;
use std::{
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use waymark_interconnect::installation::Installation;
use waymark_management::{Core, CoreConfig};
use waymark_protocol::CoreAuthentication;

#[tokio::test]
async fn edge_starts_the_tunnel_and_releases_credentials_on_failure_or_termination() {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/edge-start/commands");
    std::fs::create_dir_all(&root).unwrap();
    let dir = tempfile::tempdir_in(root).unwrap();
    let core = Core::in_memory(CoreConfig {
        zone: "example.test".into(),
        hostname: "login.example.test".into(),
    })
    .await
    .unwrap();
    // A running Core always has its key; the installation secret derives from it.
    core.initialize_authentication(
        waymark_management::authentication::EncryptionKey::new([7; 32]),
        waymark_management::authentication::AuthenticationPolicy::default(),
    )
    .await
    .unwrap();
    // Invalid connector credentials fail in Go's parser before any Cloudflare network operation.
    let access_token = core
        .bootstrap_local(
            "Edge",
            Some(waymark_management::AssignedTunnel {
                id: "test".into(),
                token: "invalid".into(),
            }),
        )
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let hold = Arc::new(AtomicBool::new(false));
    let held = Arc::new(tokio::sync::Notify::new());
    let hold_request = hold.clone();
    let waiting = held.clone();
    let router = waymark_interconnect::router(core.clone(), core.rate_limiter()).layer(
        middleware::from_fn(move |request: Request, next: Next| {
            let hold = hold_request.clone();
            let held = waiting.clone();
            async move {
                if hold.load(Ordering::SeqCst) {
                    held.notify_one();
                    return std::future::pending().await;
                }
                next.run(request).await
            }
        }),
    );
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let path = dir.path().join("edge.json");
    let saved = json!({"core":format!("{origin}/"),"pending":null,"client_id":access_token.client_id,"refresh_token":"unused","request_id":null,"installation_secret":core.installation_secret(&access_token.client_id).unwrap(),"access":{"access_token":access_token.access_token,"expires_at":(OffsetDateTime::now_utc()+time::Duration::days(1)).format(&Rfc3339).unwrap()}});
    std::fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let command = || {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_edge"));
        command
            .args(["start", "--state-dir"])
            .arg(dir.path())
            .arg("--docker-socket")
            .arg(dir.path().join("missing-docker.sock"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    };
    let result = tokio::time::timeout(Duration::from_secs(15), command().output())
        .await
        .unwrap()
        .unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("tunnel_connector"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    drop(Installation::load(&path).unwrap());
    hold.store(true, Ordering::SeqCst);
    let child = command().spawn().unwrap();
    let pid = child.id().unwrap();
    tokio::time::timeout(Duration::from_secs(10), held.notified())
        .await
        .unwrap();
    assert!(
        tokio::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .await
            .unwrap()
            .success()
    );
    let result = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    drop(Installation::load(&path).unwrap());
    server.abort();
    let _ = server.await;
    core.shutdown().await.unwrap();
}
