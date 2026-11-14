#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
use std::time::Duration;
use waymark_management::{
    AssignedTunnel, Core, CoreConfig,
    authentication::{AuthenticationPolicy, EncryptionKey},
};
use waymark_protocol::{CallContext, Interconnect, Route};
fn config() -> CoreConfig {
    CoreConfig {
        zone: "example.test".into(),
        hostname: "login.example.test".into(),
    }
}
fn directory() -> tempfile::TempDir {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/storage-tests");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::tempdir_in(root).unwrap()
}

#[tokio::test]
async fn management_hostname_cannot_replace_an_existing_registration_on_restart() {
    let directory = directory();
    let path = directory.path().join("core.db");
    let core = Core::open(config(), &path).await.unwrap();
    let access_token = core
        .bootstrap_local(
            "Core",
            Some(AssignedTunnel {
                id: "assigned".into(),
                token: "connector".into(),
            }),
        )
        .await
        .unwrap();
    core.add_route(
        CallContext::with_access_token(access_token.access_token)
            .request(Route {
                label: "app".into(),
            })
            .unwrap(),
    )
    .await
    .unwrap();
    core.shutdown().await.unwrap();
    drop(core);
    let mut next = config();
    next.hostname = "app.example.test".into();
    let error = Core::open(next, &path)
        .await
        .err()
        .expect("hostname already registered");
    assert_eq!(error.code, waymark_protocol::ErrorCode::AlreadyExists);
    assert_eq!(error.reason, "hostname_used");
}
#[tokio::test]
async fn registration_survives_restart_and_deletion_allows_a_new_registration() {
    let dir = directory();
    let path = dir.path().join("core.db");
    let core = Core::open(config(), &path).await.unwrap();
    let password = core
        .initialize_authentication(
            EncryptionKey::new([33; 32]),
            AuthenticationPolicy::default(),
        )
        .await
        .unwrap()
        .unwrap()
        .password;
    let session = core
        .sign_in("admin", &password, None)
        .await
        .unwrap()
        .dashboard_token
        .unwrap();
    let admin = core.current_user(&session).await.unwrap().id;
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
    let context = CallContext::with_access_token(access_token.access_token);
    let input = Route {
        label: "app".into(),
    };
    core.add_route(context.request(input.clone()).unwrap())
        .await
        .unwrap();
    let route = core.registrations(&admin).await.unwrap().remove(0);
    core.shutdown().await.unwrap();
    drop(core);
    let restarted = Core::open(config(), &path).await.unwrap();
    assert!(
        restarted
            .initialize_authentication(
                EncryptionKey::new([33; 32]),
                AuthenticationPolicy::default()
            )
            .await
            .unwrap()
            .is_none()
    );
    restarted
        .add_route(context.request(input.clone()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        restarted.registrations(&admin).await.unwrap(),
        std::slice::from_ref(&route)
    );
    // A retained route gets a full offline window after restart.
    tokio::time::pause();
    // Keep virtual time from auto-advancing while SQLite replies from its worker thread.
    let running = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    assert_eq!(
        restarted
            .delete_registration(&admin, &route.id)
            .await
            .unwrap_err()
            .reason,
        "route_recently_online"
    );
    tokio::time::advance(Duration::from_secs(3)).await;
    restarted
        .delete_registration(&admin, &route.id)
        .await
        .unwrap();
    assert!(restarted.registrations(&admin).await.unwrap().is_empty());
    restarted
        .add_route(context.request(input).unwrap())
        .await
        .unwrap();
    let next = restarted.registrations(&admin).await.unwrap().remove(0);
    assert_ne!(next.id, route.id);
    restarted.shutdown().await.unwrap();
    running.abort();
}

#[tokio::test]
async fn an_installation_gets_a_full_disconnected_window_after_restart() {
    let dir = directory();
    let path = dir.path().join("core.db");
    let core = Core::open(config(), &path).await.unwrap();
    let password = core
        .initialize_authentication(
            EncryptionKey::new([33; 32]),
            AuthenticationPolicy::default(),
        )
        .await
        .unwrap()
        .unwrap()
        .password;
    let session = core
        .sign_in("admin", &password, None)
        .await
        .unwrap()
        .dashboard_token
        .unwrap();
    let admin = core.current_user(&session).await.unwrap().id;
    let issued = core.install().await.unwrap();
    let id = issued["id"].as_str().unwrap();
    core.decide_installation(&session, id, true, Some("Edge"))
        .await
        .unwrap();
    core.confirm_installation(issued["installation_token"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    core.shutdown().await.unwrap();
    drop(core);
    let restarted = Core::open(config(), &path).await.unwrap();
    tokio::time::pause();
    // Keep virtual time from auto-advancing while SQLite replies from its worker thread.
    let running = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    // It may reconnect right after the restart.
    assert_eq!(
        restarted
            .delete_installation(&admin, id)
            .await
            .unwrap_err()
            .reason,
        "installation_recently_connected"
    );
    tokio::time::advance(Duration::from_secs(3)).await;
    restarted.delete_installation(&admin, id).await.unwrap();
    restarted.shutdown().await.unwrap();
    running.abort();
}
