#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
#![cfg(unix)]
use axum::{
    extract::Request,
    middleware::{self, Next},
};
use serde_json::json;
use std::{
    fs::File,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::io::{AsyncBufReadExt, BufReader};
use waymark_interconnect::installation::Installation;
use waymark_management::{Core, CoreConfig};

fn directory() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/d");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::tempdir_in(std::fs::canonicalize(root).unwrap()).unwrap()
}
fn signal(pid: u32, signal: rustix::process::Signal) {
    rustix::process::kill_process(rustix::process::Pid::from_raw(pid as i32).unwrap(), signal)
        .unwrap();
}
async fn unlocked(path: &Path) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if Installation::load(path).is_ok() {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
async fn wait_for_owner(runtime: &Path) -> PathBuf {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(entries) = std::fs::read_dir(runtime.join("waymark")) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.join("control.sock").exists() {
                        return path;
                    }
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn concurrent_cli_commands_auto_start_one_daemon_and_last_stop_releases_its_installation() {
    let directory = directory();
    let runtime = directory.path().join("run");
    std::fs::create_dir(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    let core = Core::in_memory(CoreConfig {
        zone: "example.test".into(),
        hostname: "login.example.test".into(),
    })
    .await
    .unwrap();
    let access_token = core
        .bootstrap_local(
            "Devkit",
            Some(waymark_protocol::Tunnel {
                id: "assigned".into(),
                token: "invalid".into(),
            }),
        )
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}/", listener.local_addr().unwrap());
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempted = Arc::new(tokio::sync::Notify::new());
    let counter = attempts.clone();
    let notification = attempted.clone();
    let router = waymark_interconnect::router(core.clone(), core.rate_limiter()).layer(
        middleware::from_fn(move |_: Request, _: Next| {
            let counter = counter.clone();
            let notification = notification.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                notification.notify_one();
                std::future::pending::<axum::response::Response>().await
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
    let state = directory.path().join("devkit.json");
    let value = json!({"core":origin,"pending":null,"client_id":access_token.client_id,"refresh_token":"unused","request_id":null,"access":{"access_token":access_token.access_token,"expires_at":(OffsetDateTime::now_utc()+time::Duration::days(1)).format(&Rfc3339).unwrap()}});
    std::fs::write(&state, serde_json::to_vec(&value).unwrap()).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut commands = Vec::new();
    for port in 1234..1242 {
        commands.push(
            tokio::process::Command::new(env!("CARGO_BIN_EXE_devkit"))
                .args([
                    "proxy",
                    "--port",
                    &port.to_string(),
                    "--hostname",
                    &format!("app{port}.example.test"),
                    "--state",
                ])
                .arg(&state)
                .env("XDG_RUNTIME_DIR", &runtime)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap(),
        );
    }
    for child in &mut commands {
        attached(child).await;
    }
    tokio::time::timeout(Duration::from_secs(5), attempted.notified())
        .await
        .unwrap();
    let owner = wait_for_owner(&runtime).await;
    assert!(matches!(
        Installation::load(&state),
        Err(waymark_interconnect::installation::Error::InUse)
    ));
    assert!(matches!(
        File::open(owner.join("daemon.lock")).unwrap().try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    assert_eq!(
        std::fs::metadata(owner.join("control.sock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let config = directory.path().join("waymark.json");
    let child_pid = directory.path().join("child.pid");
    std::fs::write(&config, serde_json::to_vec(&json!({"processes":[{"command":["python3","-c","import os,time;open('child.pid','w').write(str(os.getpid()));time.sleep(60)"]}]})).unwrap()).unwrap();
    let mut local = tokio::process::Command::new(env!("CARGO_BIN_EXE_devkit"))
        .args(["start", "--config"])
        .arg(&config)
        .arg("--state")
        .arg(&state)
        .env("XDG_RUNTIME_DIR", &runtime)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    attached(&mut local).await;
    let process_id = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(contents) = std::fs::read_to_string(&child_pid)
                && let Ok(pid) = contents.parse::<u32>()
            {
                break pid;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    signal(local.id().unwrap(), rustix::process::Signal::TERM);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), local.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    #[cfg(target_os = "linux")]
    assert!(!Path::new(&format!("/proc/{process_id}")).exists());
    for child in commands.iter_mut().take(7) {
        signal(child.id().unwrap(), rustix::process::Signal::TERM);
        assert!(
            tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }
    assert!(matches!(
        Installation::load(&state),
        Err(waymark_interconnect::installation::Error::InUse)
    ));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    signal(commands[7].id().unwrap(), rustix::process::Signal::TERM);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), commands[7].wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    unlocked(&state).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while owner.join("control.sock").exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        File::open(owner.join("daemon.lock"))
            .unwrap()
            .try_lock()
            .is_ok()
    );
    assert!(
        File::open(owner.join("lifecycle.lock"))
            .unwrap()
            .try_lock()
            .is_ok()
    );
    let inode = std::fs::metadata(owner.join("daemon.lock")).unwrap().ino();
    let spawn = || {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_devkit"));
        command
            .args([
                "proxy",
                "--port",
                "1300",
                "--hostname",
                "restart.example.test",
                "--state",
            ])
            .arg(&state)
            .env("XDG_RUNTIME_DIR", &runtime)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command.spawn().unwrap()
    };
    let mut restarted = spawn();
    attached(&mut restarted).await;
    let probe = tokio::net::UnixStream::connect(owner.join("control.sock"))
        .await
        .unwrap();
    let daemon_pid = probe.peer_cred().unwrap().pid().unwrap() as u32;
    drop(probe);
    assert_ne!(daemon_pid, restarted.id().unwrap());
    signal(daemon_pid, rustix::process::Signal::KILL);
    assert!(
        !tokio::time::timeout(Duration::from_secs(5), restarted.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    unlocked(&state).await;
    assert!(owner.join("control.sock").exists());
    let mut recovered = spawn();
    attached(&mut recovered).await;
    assert_eq!(
        std::fs::metadata(owner.join("daemon.lock")).unwrap().ino(),
        inode
    );
    signal(recovered.id().unwrap(), rustix::process::Signal::KILL);
    let _ = recovered.wait().await.unwrap();
    unlocked(&state).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while owner.join("control.sock").exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    server.abort();
    let _ = server.await;
    core.shutdown().await.unwrap();
}

async fn attached(child: &mut tokio::process::Child) {
    let mut lines = BufReader::new(child.stderr.as_mut().unwrap()).lines();
    let line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(line.as_deref(), Some("Starting Devkit services..."));
}

#[tokio::test]
async fn devkit_reports_bad_local_process_configuration_before_spawning() {
    let directory = directory();
    let config = directory.path().join("waymark.json");
    std::fs::write(&config, br#"{"processes":[{"command":[],"services":[]}]}"#).unwrap();
    let result = tokio::process::Command::new(env!("CARGO_BIN_EXE_devkit"))
        .args(["start", "--config"])
        .arg(&config)
        .arg("--state")
        .arg(directory.path().join("missing.json"))
        .output()
        .await
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("a local process needs a command"));
}
