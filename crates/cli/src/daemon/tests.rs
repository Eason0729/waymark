use super::*;
use std::{fs::File, path::PathBuf};
use tokio::sync::oneshot;
use waymark_management::{Core, CoreConfig};

struct Fixture {
    _directory: tempfile::TempDir,
    directory: RuntimeDirectory,
    state: PathBuf,
    core: Core,
    task: tokio::task::JoinHandle<io::Result<()>>,
}
impl Fixture {
    async fn new() -> (Self, File) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/d");
        std::fs::create_dir_all(&root).unwrap();
        let temporary = tempfile::tempdir_in(root).unwrap();
        let directory = RuntimeDirectory(temporary.path().to_owned());
        let startup = directory.lock_lifecycle().await.unwrap();
        let owner = directory.open_lock("daemon.lock").unwrap();
        owner.try_lock().unwrap();
        let listener = UnixListener::bind(directory.socket()).unwrap();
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
                    token: "connector".into(),
                }),
            )
            .await
            .unwrap();
        let (client, proxy, source) = waymark_proxy::InterconnectClient::new(
            waymark_interconnect::in_process(core.clone()),
            access_token,
            core.rate_limiter(),
            waymark_proxy::ProxyConfig {
                core_hostname: "login.example.test".into(),
            },
        )
        .unwrap();
        let stop = CancellationToken::new();
        let (ready, proxy_ready) = oneshot::channel();
        let runtime_stop = stop.clone();
        let runtime = async move {
            ready
                .send((proxy, source))
                .map_err(|_| io::Error::other("startup cancelled"))?;
            client.run(runtime_stop).await.map_err(io::Error::other)
        };
        let state = temporary.path().join("state.json");
        let task = tokio::spawn(server::serve(
            listener,
            directory.clone(),
            owner,
            state.clone(),
            stop,
            runtime,
            proxy_ready,
        ));
        (
            Self {
                _directory: temporary,
                directory,
                state,
                core,
                task,
            },
            startup,
        )
    }
    async fn attach(&self, services: Vec<ServiceConfig>) -> io::Result<DaemonCommand> {
        let _lock = self.directory.lock_lifecycle().await?;
        attach(&self.directory, &self.state, services).await
    }
    async fn finish(self) {
        tokio::time::timeout(Duration::from_secs(3), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        self.directory
            .open_lock("daemon.lock")
            .unwrap()
            .try_lock()
            .unwrap();
        self.directory
            .open_lock("lifecycle.lock")
            .unwrap()
            .try_lock()
            .unwrap();
        assert!(!self.directory.socket().exists());
        assert!(self.directory.0.join("daemon.lock").exists());
        assert!(self.directory.0.join("lifecycle.lock").exists());
        self.core.shutdown().await.unwrap();
    }
}
async fn attach(
    directory: &RuntimeDirectory,
    state: &Path,
    services: Vec<ServiceConfig>,
) -> io::Result<DaemonCommand> {
    let (read, mut write) = UnixStream::connect(directory.socket()).await?.into_split();
    let mut read = ipc::reader(read);
    ipc::write(
        &mut write,
        &Command::Start {
            version: ipc::VERSION,
            state: state.to_owned(),
            services,
        },
    )
    .await?;
    match ipc::read::<Response>(&mut read).await? {
        Some(Response::Attached) => Ok(DaemonCommand { read, write }),
        Some(Response::Error { message }) => Err(io::Error::other(message)),
        response => Err(io::Error::other(format!(
            "unexpected response {response:?}"
        ))),
    }
}
fn service(hostname: &str, port: u16) -> ServiceConfig {
    ServiceConfig {
        hostname: hostname.into(),
        port,
        path: "/".into(),
        authorization: "public".into(),
    }
}

#[tokio::test]
async fn concurrent_commands_share_one_daemon_and_only_the_last_stop_shuts_it_down() {
    let (fixture, startup) = Fixture::new().await;
    let mut first = attach(
        &fixture.directory,
        &fixture.state,
        vec![service("first.example.test", 1234)],
    )
    .await
    .unwrap();
    drop(startup);
    first.ready().await.unwrap();
    let others = futures_util::future::join_all((0..8).map(|index| {
        fixture.attach(vec![service(
            &format!("app{index}.example.test"),
            2000 + index,
        )])
    }))
    .await;
    for other in others {
        let mut other = other.unwrap();
        other.ready().await.unwrap();
        other.stop().await.unwrap();
    }
    assert!(matches!(
        fixture
            .directory
            .open_lock("daemon.lock")
            .unwrap()
            .try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    first.stop().await.unwrap();
    fixture.finish().await;
}

#[tokio::test]
async fn a_new_command_holding_the_lifecycle_lock_wins_against_idle_shutdown() {
    let (fixture, startup) = Fixture::new().await;
    let mut first = attach(
        &fixture.directory,
        &fixture.state,
        vec![service("app.example.test", 1234)],
    )
    .await
    .unwrap();
    drop(startup);
    first.ready().await.unwrap();
    let start = fixture.directory.lock_lifecycle().await.unwrap();
    first.stop().await.unwrap();
    let mut next = attach(
        &fixture.directory,
        &fixture.state,
        vec![service("app.example.test", 1234)],
    )
    .await
    .unwrap();
    drop(start);
    next.ready().await.unwrap();
    next.stop().await.unwrap();
    fixture.finish().await;
}

#[tokio::test]
async fn incompatible_command_settings_do_not_invalidate_an_existing_service() {
    let (fixture, startup) = Fixture::new().await;
    let mut first = attach(
        &fixture.directory,
        &fixture.state,
        vec![service("app.example.test", 1234)],
    )
    .await
    .unwrap();
    drop(startup);
    first.ready().await.unwrap();
    assert!(
        fixture
            .attach(vec![service("app.example.test", 9999)])
            .await
            .is_err()
    );
    let mut compatible = fixture
        .attach(vec![service("app.example.test", 1234)])
        .await
        .unwrap();
    compatible.ready().await.unwrap();
    first.stop().await.unwrap();
    compatible.stop().await.unwrap();
    fixture.finish().await;
}

#[tokio::test]
async fn core_rejecting_one_registration_does_not_stop_other_commands() {
    let (fixture, startup) = Fixture::new().await;
    let mut first = attach(
        &fixture.directory,
        &fixture.state,
        vec![service("app.example.test", 1234)],
    )
    .await
    .unwrap();
    drop(startup);
    first.ready().await.unwrap();
    let mut rejected = fixture
        .attach(vec![service("other.invalid", 1234)])
        .await
        .unwrap();
    assert!(
        rejected
            .ready()
            .await
            .unwrap_err()
            .to_string()
            .contains("hostname_outside_zone")
    );
    let mut next = fixture
        .attach(vec![service("next.example.test", 4321)])
        .await
        .unwrap();
    next.ready().await.unwrap();
    first.stop().await.unwrap();
    next.stop().await.unwrap();
    fixture.finish().await;
}

#[tokio::test]
async fn losing_a_cli_during_its_initial_message_does_not_leave_an_idle_daemon() {
    let (fixture, startup) = Fixture::new().await;
    let mut stream = UnixStream::connect(fixture.directory.socket())
        .await
        .unwrap();
    use tokio::io::AsyncWriteExt;
    stream.write_all(&[0, 0]).await.unwrap();
    drop(stream);
    drop(startup);
    fixture.finish().await;
}

#[tokio::test]
async fn ipc_keeps_a_partial_frame_when_another_event_cancels_a_read() {
    use tokio::io::AsyncWriteExt;
    let (mut write, read) = tokio::io::duplex(256);
    let mut read = ipc::reader(read);
    let bytes = serde_json::to_vec(&Response::Ready).unwrap();
    write
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .unwrap();
    write.write_all(&bytes[..3]).await.unwrap();
    {
        let pending = ipc::read::<Response>(&mut read);
        tokio::pin!(pending);
        assert!(futures_util::poll!(&mut pending).is_pending());
    }
    write.write_all(&bytes[3..]).await.unwrap();
    assert!(matches!(
        ipc::read::<Response>(&mut read).await.unwrap(),
        Some(Response::Ready)
    ));
}

#[tokio::test]
async fn shutdown_keeps_new_commands_out_until_the_runtime_has_finished_cleanup() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/d");
    std::fs::create_dir_all(&root).unwrap();
    let temporary = tempfile::tempdir_in(root).unwrap();
    let directory = RuntimeDirectory(temporary.path().to_owned());
    let startup = directory.lock_lifecycle().await.unwrap();
    let owner = directory.open_lock("daemon.lock").unwrap();
    owner.try_lock().unwrap();
    let listener = UnixListener::bind(directory.socket()).unwrap();
    let state = temporary.path().join("state.json");
    let stop = CancellationToken::new();
    let runtime_stop = stop.clone();
    let (ready, proxy_ready) = oneshot::channel();
    let (cleanup, cleaning) = oneshot::channel();
    let (finish, finished) = oneshot::channel();
    let runtime = async move {
        let _ready = ready;
        runtime_stop.cancelled().await;
        cleanup.send(()).unwrap();
        finished.await.unwrap();
        Ok(())
    };
    let task = tokio::spawn(server::serve(
        listener,
        directory.clone(),
        owner,
        state.clone(),
        stop,
        runtime,
        proxy_ready,
    ));
    let first = attach(&directory, &state, vec![]).await.unwrap();
    drop(startup);
    first.stop().await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), cleaning)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        directory.open_lock("lifecycle.lock").unwrap().try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    assert!(matches!(
        directory.open_lock("daemon.lock").unwrap().try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    let next_directory = directory.clone();
    let next_start = tokio::spawn(async move { next_directory.lock_lifecycle().await.unwrap() });
    finish.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let next_lock = next_start.await.unwrap();
    assert!(!directory.socket().exists());
    directory
        .open_lock("daemon.lock")
        .unwrap()
        .try_lock()
        .unwrap();
    drop(next_lock);
}

#[tokio::test]
async fn runtime_failure_disconnects_commands_and_releases_daemon_ownership() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/d");
    std::fs::create_dir_all(&root).unwrap();
    let temporary = tempfile::tempdir_in(root).unwrap();
    let directory = RuntimeDirectory(temporary.path().to_owned());
    let startup = directory.lock_lifecycle().await.unwrap();
    let owner = directory.open_lock("daemon.lock").unwrap();
    owner.try_lock().unwrap();
    let listener = UnixListener::bind(directory.socket()).unwrap();
    let state = temporary.path().join("state.json");
    let (ready, proxy_ready) = oneshot::channel();
    let (fail, failed) = oneshot::channel();
    let runtime = async move {
        let _ready = ready;
        failed.await.unwrap();
        Err(io::Error::other("connector failed"))
    };
    let task = tokio::spawn(server::serve(
        listener,
        directory.clone(),
        owner,
        state.clone(),
        CancellationToken::new(),
        runtime,
        proxy_ready,
    ));
    let mut command = attach(&directory, &state, vec![]).await.unwrap();
    drop(startup);
    fail.send(()).unwrap();
    assert!(
        command
            .disconnected()
            .await
            .unwrap_err()
            .to_string()
            .contains("connector failed")
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    directory
        .open_lock("daemon.lock")
        .unwrap()
        .try_lock()
        .unwrap();
    directory
        .open_lock("lifecycle.lock")
        .unwrap()
        .try_lock()
        .unwrap();
    assert!(!directory.socket().exists());
}
