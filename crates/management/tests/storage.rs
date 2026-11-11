#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};
use waymark_management::{
    Core, CoreConfig,
    authentication::{AuthenticationPolicy, EncryptionKey},
};
use waymark_protocol::{AddRouteRequest, CallContext, Interconnect, Tunnel};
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
            Some(Tunnel {
                id: "assigned".into(),
                token: "connector".into(),
            }),
        )
        .await
        .unwrap();
    core.add_route(
        CallContext::with_access_token(access_token.access_token)
            .request(AddRouteRequest {
                hostname: "app.example.test".into(),
                paths: vec!["/".into()],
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
async fn compatible_creation_survives_restart_and_deletion_allows_a_new_registration() {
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
            Some(Tunnel {
                id: "tunnel".into(),
                token: "connector".into(),
            }),
        )
        .await
        .unwrap();
    let context = CallContext::with_access_token(access_token.access_token);
    let input = AddRouteRequest {
        hostname: "app.example.test".into(),
        paths: vec!["/".into()],
    };
    let route = core
        .add_route(context.request(input.clone()).unwrap())
        .await
        .unwrap()
        .into_inner();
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
    assert_eq!(
        restarted
            .add_route(context.request(input.clone()).unwrap())
            .await
            .unwrap()
            .into_inner(),
        route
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
    tokio::time::advance(std::time::Duration::from_secs(3)).await;
    restarted
        .delete_registration(&admin, &route.id)
        .await
        .unwrap();
    assert!(restarted.registrations(&admin).await.unwrap().is_empty());
    let next = restarted
        .add_route(context.request(input).unwrap())
        .await
        .unwrap()
        .into_inner();
    assert_ne!(next.id, route.id);
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    assert!(
        db.query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT name FROM sqlite_master WHERE type='table' AND name='request_mutations'"
        ))
        .await
        .unwrap()
        .is_none()
    );
    db.close().await.unwrap();
    restarted.shutdown().await.unwrap();
    running.abort();
}

#[tokio::test]
async fn another_client_cannot_reuse_or_replace_a_hostname() {
    use sha2::{Digest, Sha256};
    use waymark_protocol::UpdateRouteRequest;

    let dir = directory();
    let path = dir.path().join("core.db");
    let core = Core::open(config(), &path).await.unwrap();
    let access_token = core
        .bootstrap_local(
            "owner",
            Some(Tunnel {
                id: "tunnel".into(),
                token: "connector".into(),
            }),
        )
        .await
        .unwrap();
    let owner = CallContext::with_access_token(access_token.access_token);
    let input = AddRouteRequest {
        hostname: "app.example.test".into(),
        paths: vec!["/".into()],
    };
    let route = core
        .add_route(owner.request(input.clone()).unwrap())
        .await
        .unwrap()
        .into_inner();
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    db.execute_raw(Statement::from_sql_and_values(DbBackend::Sqlite,
        "INSERT INTO clients(id,display_name,approved_seconds,approved_nanos,revoked,credential_hash,tunnel_id,connector_token,tunnel_expires_seconds,tunnel_expires_nanos) SELECT 'other','other',approved_seconds,approved_nanos,0,?,tunnel_id,connector_token,tunnel_expires_seconds,tunnel_expires_nanos FROM clients LIMIT 1",
        [Sha256::digest(b"other-secret").to_vec().into()])).await.unwrap();
    db.close().await.unwrap();
    let other = CallContext::with_access_token("other-secret");
    assert_eq!(
        core.add_route(other.request(input.clone()).unwrap())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::AlreadyExists
    );
    assert_eq!(
        core.update_route(
            other
                .request(UpdateRouteRequest {
                    id: route.id.clone(),
                    paths: vec!["/other".into()]
                })
                .unwrap()
        )
        .await
        .unwrap_err()
        .code(),
        tonic::Code::NotFound
    );
    assert_eq!(
        core.add_route(owner.request(input).unwrap())
            .await
            .unwrap()
            .into_inner(),
        route
    );
    core.shutdown().await.unwrap();
}
