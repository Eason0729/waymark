use crate::{
    config::{self, Config},
    runtime,
};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use waymark_management::{
    Core, CoreConfig,
    authentication::{AuthenticationPolicy, EncryptionKey},
};

// Reuse the provider's HTTP fixture so production provider operations run unchanged.
#[allow(dead_code)]
#[path = "../../management/tests/provider_support/mod.rs"]
mod provider_support;

#[path = "../../docker/tests/support/mod.rs"]
mod docker_support;

fn directory() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/core-start/tests");
    std::fs::create_dir_all(&root).unwrap();
    // Core requires a private state directory; tempfile otherwise follows the umask.
    tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(root.canonicalize().unwrap())
        .unwrap()
}
fn settings(path: &Path) -> Config {
    let args = config::command()
        .try_get_matches_from([
            "core",
            "start",
            "--zone",
            "example.test",
            "--account-id",
            "0123456789abcdef0123456789abcdef",
            "--zone-id",
            "0123456789abcdef0123456789abcdef",
            "--api-token",
            "test-token",
            "--encryption-key",
            &data_encoding::BASE64.encode(&[42; 32]),
            "--state-dir",
            path.to_str().unwrap(),
            "--docker-socket",
            path.join("missing-docker.sock").to_str().unwrap(),
        ])
        .unwrap();
    Config::from_args(args.subcommand_matches("start").unwrap()).unwrap()
}
async fn ready(client: &reqwest::Client, path: &str) -> reqwest::Response {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(response) = client
                .get(format!("http://localhost{path}"))
                .header("host", "dashboard.example.test")
                .header("cf-connecting-ip", "192.0.2.1")
                .send()
                .await
            {
                return response;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn core_serves_its_bundled_dashboard_over_unix_and_reuses_state_after_restart() {
    let dir = directory();
    let remote = provider_support::Remote::start().await;
    remote.state.lock().await.proxy_service =
        Some(format!("unix:{}", dir.path().join("core.sock").display()));
    let mut installation = None;
    for _ in 0..2 {
        let config = settings(dir.path());
        let socket = dir.path().join("core.sock");
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let (connected, ready_connector) = oneshot::channel();
        let finished = Arc::new(AtomicBool::new(false));
        let done = finished.clone();
        let task = tokio::spawn(runtime::start(
            config,
            remote.client.clone(),
            cancel,
            move |config, cancel| {
                assert!(config.service.starts_with("unix:"));
                assert_eq!(config.token, "connector-secret");
                connected.send(()).unwrap();
                Box::pin(async move {
                    cancel.cancelled().await;
                    done.store(true, Ordering::SeqCst);
                    Ok(())
                })
            },
        ));
        let client = reqwest::Client::builder()
            .unix_socket(socket.clone())
            .no_proxy()
            .build()
            .unwrap();
        let page = ready(&client, "/domains/example").await;
        assert_eq!(page.status(), 200);
        assert!(
            page.headers()["content-type"]
                .to_str()
                .unwrap()
                .contains("text/html")
        );
        assert!(page.text().await.unwrap().contains("<html"));
        let unauthorized = ready(&client, "/web/me").await;
        assert_eq!(unauthorized.status(), 401);
        let reserved = ready(&client, "/web/unknown").await;
        assert_eq!(reserved.status(), 404);
        tokio::time::timeout(Duration::from_secs(10), ready_connector)
            .await
            .unwrap()
            .unwrap();
        // Docker remains unavailable throughout; it must not take management offline.
        assert_eq!(ready(&client, "/login").await.status(), 200);
        let mut other = settings(&dir.path().join("other"));
        other.socket = Some(socket.clone());
        let error = runtime::start(
            other,
            remote.client.clone(),
            CancellationToken::new(),
            |_, _| panic!("socket already owned"),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("Unix socket is already in use"));
        assert_eq!(ready(&client, "/login").await.status(), 200);
        let lock = std::fs::File::open(dir.path().join("core.lock")).unwrap();
        assert!(matches!(
            lock.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(finished.load(Ordering::SeqCst));
        assert!(!socket.exists());
        lock.try_lock().unwrap();
        drop(lock);
        let core = Core::open(
            CoreConfig {
                zone: "example.test".into(),
                hostname: "dashboard.example.test".into(),
            },
            dir.path().join("core.db"),
        )
        .await
        .unwrap();
        assert!(
            core.initialize_authentication(
                EncryptionKey::new([42; 32]),
                AuthenticationPolicy::default()
            )
            .await
            .unwrap()
            .is_none()
        );
        let access_token = core.bootstrap_local("Core", None).await.unwrap();
        if let Some(id) = &installation {
            assert_eq!(&access_token.client_id, id);
        } else {
            installation = Some(access_token.client_id);
        }
        core.shutdown().await.unwrap();
        drop(core);
    }
    let state = remote.state.lock().await;
    assert_eq!(state.tunnel_creates, 1);
    assert_eq!(state.dns_creates, 1);
    assert_eq!(state.dns[0]["name"], "dashboard.example.test");
}

#[tokio::test]
async fn interruption_during_dns_provisioning_releases_socket_and_state_lock() {
    let dir = directory();
    let remote = provider_support::Remote::start().await;
    remote.state.lock().await.proxy_service =
        Some(format!("unix:{}", dir.path().join("core.sock").display()));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    remote.state.lock().await.hold_dns_create = Some(gate.clone());
    let stop = CancellationToken::new();
    let task = tokio::spawn(runtime::start(
        settings(dir.path()),
        remote.client.clone(),
        stop.clone(),
        |_, _| panic!("connector started before DNS completion"),
    ));
    let socket = dir.path().join("core.sock");
    let client = reqwest::Client::builder()
        .unix_socket(socket.clone())
        .no_proxy()
        .build()
        .unwrap();
    assert_eq!(ready(&client, "/web/me").await.status(), 401);
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!socket.exists());
    std::fs::File::open(dir.path().join("core.lock"))
        .unwrap()
        .try_lock()
        .unwrap();
    gate.add_permits(1);
}

#[test]
fn environment_settings_have_defaults_and_secret_validation_does_not_echo_values() {
    let dir = directory();
    let config = settings(dir.path());
    assert_eq!(config.core.hostname, "dashboard.example.test");
    assert!(config.socket.is_none());
    assert_eq!(config.authentication.minimum_password_length, 12);
    let args = config::command()
        .try_get_matches_from([
            "core",
            "start",
            "--zone",
            "example.test",
            "--account-id",
            "0123456789abcdef0123456789abcdef",
            "--zone-id",
            "0123456789abcdef0123456789abcdef",
            "--api-token",
            "private-token",
            "--encryption-key",
            "private-key",
        ])
        .unwrap();
    let error = Config::from_args(args.subcommand_matches("start").unwrap())
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("private-key"));
    assert!(!error.contains("private-token"));
}

#[tokio::test]
async fn management_and_docker_services_share_the_unix_listener_and_assigned_tunnel() {
    let dir = directory();
    let remote = provider_support::Remote::start().await;
    remote.state.lock().await.proxy_service =
        Some(format!("unix:{}", dir.path().join("core.sock").display()));
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = backend.local_addr().unwrap().port();
    let backend_task = tokio::spawn(async move {
        axum::serve(
            backend,
            axum::Router::new().fallback(|| async { "application response" }),
        )
        .await
        .unwrap();
    });
    let engine = Arc::new(docker_support::Engine::default());
    engine.put(docker_support::container("abc123", "app", port));
    let mut config = settings(dir.path());
    config.docker.socket_path = dir.path().join("docker.sock");
    let docker_listener = tokio::net::UnixListener::bind(&config.docker.socket_path).unwrap();
    let router = engine.router();
    let docker_task = tokio::spawn(async move {
        axum::serve(docker_listener, router).await.unwrap();
    });
    let stop = CancellationToken::new();
    let cancel = stop.clone();
    let runtime = tokio::spawn(runtime::start(
        config,
        remote.client.clone(),
        cancel,
        |_, stop| {
            Box::pin(async move {
                stop.cancelled().await;
                Ok(())
            })
        },
    ));
    let client = reqwest::Client::builder()
        .unix_socket(dir.path().join("core.sock"))
        .no_proxy()
        .build()
        .unwrap();
    assert_eq!(ready(&client, "/login").await.status(), 200);
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(response) = client
                .get("http://localhost/")
                .header("host", "app.example.test")
                .header("cf-connecting-ip", "192.0.2.2")
                .send()
                .await
                && response.status() == 200
            {
                assert_eq!(response.text().await.unwrap(), "application response");
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // The management hostname is reserved; a Docker label cannot replace its dashboard.
    engine.put(docker_support::container("def456", "dashboard", port));
    engine.raw_event("{\"Type\":\"container\",\"Action\":\"start\",\"Actor\":{\"ID\":\"def456\"},\"timeNano\":1793664000000000001}\n".into()).await;
    assert_eq!(ready(&client, "/web/me").await.status(), 401);
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(10), runtime)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(remote.state.lock().await.tunnel_creates, 1);
    docker_task.abort();
    backend_task.abort();
    let _ = tokio::join!(docker_task, backend_task);
}

#[test]
fn missing_key_is_created_once_and_never_beside_an_existing_database() {
    use std::os::unix::fs::PermissionsExt;
    let directory = directory();
    let state = directory.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(super::private_directory(&state, false).is_err());
    super::private_directory(&state, true).unwrap();
    assert_eq!(
        std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    super::stored_key(&state).unwrap();
    let path = state.join("encryption.key");
    let saved = std::fs::read(&path).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    super::stored_key(&state).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), saved);

    std::fs::remove_file(&path).unwrap();
    std::fs::write(state.join("core.db"), b"").unwrap();
    let error = super::stored_key(&state).err().unwrap();
    assert!(error.to_string().contains("WAYMARK_ENCRYPTION_KEY"));
    assert!(!std::fs::exists(&path).unwrap());

    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(super::private_directory(&state, true).is_err());
}
