//! Devkit's private CLI/daemon IPC and per-installation network ownership.
//! The CLI is the IPC client; the same executable runs the background daemon.
pub(crate) mod commands;
pub(crate) mod config;
mod ipc;
pub(crate) mod lifecycle;
mod server;

use config::ServiceConfig;
use ipc::{Command, Response};
use lifecycle::RuntimeDirectory;
use std::{
    fs::OpenOptions,
    io,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::oneshot,
};
use tokio_util::sync::CancellationToken;
use waymark::interconnect::installation::Installation;
use waymark::proxy::{ApplicationSource, Proxy};

/// Held by the running daemon for its whole life.
const DAEMON_LOCK: &str = "daemon.lock";
const DAEMON_LOG: &str = "daemon.log";

pub(crate) struct DaemonCommand {
    read: tokio_util::codec::FramedRead<
        tokio::net::unix::OwnedReadHalf,
        tokio_util::codec::LengthDelimitedCodec,
    >,
    write: tokio::net::unix::OwnedWriteHalf,
}
impl DaemonCommand {
    pub async fn start(
        state: &Path,
        log_filter: &str,
        services: Vec<ServiceConfig>,
    ) -> io::Result<Self> {
        for service in &services {
            service.validate()?;
        }
        let state = std::fs::canonicalize(state)?;
        let directory = RuntimeDirectory::for_installation(&state)?;
        let _lifecycle = directory.lock_lifecycle().await?;
        let stream = tokio::time::timeout(
            Duration::from_secs(15),
            connect(&directory, &state, log_filter),
        )
        .await
        .map_err(|_| {
            io::Error::other("Devkit daemon did not become available within 15 seconds")
        })??;
        if !stream
            .peer_cred()
            .is_ok_and(|peer| peer.uid() == rustix::process::getuid().as_raw())
        {
            return Err(io::Error::other("Devkit daemon belongs to another user"));
        }
        let (read, mut write) = stream.into_split();
        let mut read = ipc::reader(read);
        ipc::write(
            &mut write,
            &Command::Start {
                version: ipc::VERSION,
                state,
                services,
            },
        )
        .await?;
        match ipc::read::<Response>(&mut read).await? {
            Some(Response::Attached) => Ok(Self { read, write }),
            Some(Response::Error { message }) => Err(io::Error::other(message)),
            _ => Err(io::Error::other(
                "Devkit daemon disconnected before accepting command",
            )),
        }
    }
    pub async fn ready(&mut self) -> io::Result<()> {
        match ipc::read::<Response>(&mut self.read).await? {
            Some(Response::Ready) => Ok(()),
            Some(Response::Error { message }) => Err(io::Error::other(message)),
            _ => Err(io::Error::other(
                "Devkit daemon stopped before services became ready",
            )),
        }
    }
    pub async fn disconnected(&mut self) -> io::Result<()> {
        match ipc::read::<Response>(&mut self.read).await? {
            Some(Response::Error { message }) => Err(io::Error::other(message)),
            _ => Err(io::Error::other("Devkit daemon stopped")),
        }
    }
    pub async fn stop(mut self) -> io::Result<()> {
        ipc::write(&mut self.write, &Command::Stop).await?;
        loop {
            match ipc::read::<Response>(&mut self.read).await? {
                Some(Response::Stopped) => return Ok(()),
                Some(Response::Ready) => (),
                Some(Response::Error { message }) => return Err(io::Error::other(message)),
                _ => {
                    return Err(io::Error::other(
                        "Devkit daemon stopped before acknowledging cleanup",
                    ));
                }
            }
        }
    }
}

async fn connect(
    directory: &RuntimeDirectory,
    state: &Path,
    log_filter: &str,
) -> io::Result<UnixStream> {
    loop {
        match UnixStream::connect(directory.socket()).await {
            Ok(stream) => return Ok(stream),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) => {}
            Err(error) => return Err(error),
        }
        let owner = directory.open_lock(DAEMON_LOCK)?;
        match owner.try_lock() {
            Ok(()) => {
                drop(owner);
                launch(directory, state, log_filter).await?;
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                // An orphaned launcher may have left a daemon still initializing.
                // Ownership, rather than the delay, decides whether another may launch.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
        }
    }
}
async fn launch(directory: &RuntimeDirectory, state: &Path, log_filter: &str) -> io::Result<()> {
    let log_path = directory.0.join(DAEMON_LOG);
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&log_path)?;
    let mut child = tokio::process::Command::new(std::env::current_exe()?)
        .arg("__daemon")
        .arg("--state-dir")
        .arg(state.parent().expect("state file inside its directory"))
        .arg("--log")
        .arg(log_filter)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(log)
        .spawn()?;
    let mut output = ipc::reader(child.stdout.take().expect("piped startup response"));
    match ipc::read::<Response>(&mut output).await? {
        Some(Response::Ready) => Ok(()),
        _ => {
            let _ = child.wait().await;
            // A daemon from an interrupted launch may have won the ownership lock.
            let owner = directory.open_lock(DAEMON_LOCK)?;
            if matches!(owner.try_lock(), Err(std::fs::TryLockError::WouldBlock)) {
                return Ok(());
            }
            Err(io::Error::other(format!(
                "Devkit daemon failed to start; see {}",
                log_path.display()
            )))
        }
    }
}

pub(crate) async fn run(state: &Path) -> io::Result<()> {
    rustix::process::setsid().map_err(io::Error::from)?;
    let state = std::fs::canonicalize(state)?;
    let directory = RuntimeDirectory::for_installation(&state)?;
    let owner = directory.open_lock(DAEMON_LOCK)?;
    owner.try_lock().map_err(io::Error::other)?;
    let installation = Installation::load(&state).map_err(io::Error::other)?;
    match std::fs::remove_file(directory.socket()) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(directory.socket())?;
    let startup = async {
        std::fs::set_permissions(directory.socket(), std::fs::Permissions::from_mode(0o600))?;
        ipc::write(&mut tokio::io::stdout(), &Response::Ready).await
    };
    if let Err(error) = startup.await {
        drop(listener);
        // The daemon still owns its lock. The launcher may be holding the lifecycle lock.
        let _ = std::fs::remove_file(directory.socket());
        return Err(error);
    }
    let stop = CancellationToken::new();
    let signal_stop = stop.clone();
    let signal = tokio::spawn(async move {
        let _ = waymark::program::shutdown_signal().await;
        signal_stop.cancel();
    });
    let (ready, proxy_ready) = oneshot::channel();
    let runtime = run_proxy(installation, ready, stop.clone());
    let result = server::serve(
        listener,
        directory,
        owner,
        state,
        stop,
        runtime,
        proxy_ready,
    )
    .await;
    signal.abort();
    let _ = signal.await;
    result
}

async fn run_proxy(
    installation: Installation,
    ready: oneshot::Sender<(Proxy, ApplicationSource)>,
    stop: CancellationToken,
) -> io::Result<()> {
    let hostname = installation
        .core_url()
        .host_str()
        .expect("validated Core")
        .to_owned();
    let api = waymark::interconnect::Connector::for_installation(installation)
        .map_err(io::Error::other)?;
    let (runner, proxy, source) = waymark::proxy::ProxyRunner::new(
        api,
        waymark::rate_limit::RateLimiter::default(),
        waymark::proxy::ProxyConfig {
            management_hostname: hostname,
        },
    )
    .map_err(io::Error::other)?;
    if ready.send((proxy, source)).is_err() {
        return Ok(());
    }
    runner.run_with_tunnel(stop).await.map_err(io::Error::other)
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
mod tests;
