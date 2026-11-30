//! Own persistent state, one Unix listener, Docker observation and the assigned connector.
use crate::{config::Config, dashboard};
use axum::{Router, middleware};
use cloudflared::ConnectorConfig;
use futures_util::future::BoxFuture;
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    time::Duration,
};
use tokio::net::UnixListener;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use waymark::management::{CloudflareConfig, Core, authentication::EncryptionKey};
use waymark::program::private_directory;

/// Files in Core's state directory.
const LOCK: &str = "core.lock";
const SOCKET: &str = "core.sock";
/// Delay before restarting a failed tunnel connector.
const CONNECTOR_RETRY: std::time::Duration = std::time::Duration::from_secs(5);
pub(crate) const DATABASE: &str = "core.db";
pub(crate) const ENCRYPTION_KEY: &str = "encryption.key";

struct StateDirectory {
    _lock: File,
    _socket_lock: File,
    socket: PathBuf,
}
impl StateDirectory {
    fn open(config: &Config) -> io::Result<(Self, UnixListener)> {
        private_directory(&config.state_dir)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(config.state_dir.join(LOCK))?;
        lock.try_lock()
            .map_err(|_| io::Error::other("Core state directory is already in use"))?;
        let socket = config
            .socket
            .clone()
            .unwrap_or_else(|| config.state_dir.join(SOCKET));
        if !socket.is_absolute() || socket.as_os_str().as_encoded_bytes().len() >= 104 {
            return Err(io::Error::other(
                "WAYMARK_SOCKET must be an absolute Unix socket path shorter than 104 bytes",
            ));
        }
        private_directory(
            socket
                .parent()
                .ok_or_else(|| io::Error::other("invalid socket parent"))?,
        )?;
        let mut socket_lock_name = socket.as_os_str().to_owned();
        socket_lock_name.push(".lock");
        let socket_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(socket_lock_name)?;
        socket_lock
            .try_lock()
            .map_err(|_| io::Error::other("Core Unix socket is already in use"))?;
        match std::fs::symlink_metadata(&socket) {
            Ok(metadata) if metadata.file_type().is_socket() => std::fs::remove_file(&socket)?,
            Ok(_) => {
                return Err(io::Error::other(
                    "WAYMARK_SOCKET points to an existing non-socket file",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&socket)?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
        Ok((
            Self {
                _lock: lock,
                _socket_lock: socket_lock,
                socket,
            },
            listener,
        ))
    }
}
impl Drop for StateDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}
/// Read `encryption.key`, creating it before the first `core.db`. A database without its key
/// would hold secrets that no generated key can decrypt.
fn stored_key(state_dir: &std::path::Path) -> io::Result<EncryptionKey> {
    let path = state_dir.join(ENCRYPTION_KEY);
    match std::fs::read_to_string(&path) {
        Ok(encoded) => {
            return crate::config::decode_key(&encoded, &path.display().to_string());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    if std::fs::exists(state_dir.join(DATABASE))? {
        return Err(io::Error::other(format!(
            "{} is missing but core.db exists; restore it or set WAYMARK_ENCRYPTION_KEY",
            path.display()
        )));
    }
    let encoded = crate::config::generate_key()?;
    let temporary = state_dir.join(format!(".{ENCRYPTION_KEY}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&temporary);
    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&temporary)?;
        file.write_all(encoded.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::hard_link(&temporary, &path)?;
        let _ = std::fs::remove_file(&temporary);
        if let Ok(directory) = File::open(state_dir) {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    crate::config::decode_key(&encoded, &path.display().to_string())
}

pub(crate) async fn run<F>(
    mut config: Config,
    cloudflare: cloudflare_api::Cloudflare,
    stop: CancellationToken,
    start_connector: F,
) -> io::Result<()>
where
    F: FnOnce(ConnectorConfig, CancellationToken) -> BoxFuture<'static, io::Result<()>>
        + Send
        + 'static,
{
    let (directory, listener) = StateDirectory::open(&config)?;
    if config.encryption_key.is_none() {
        config.encryption_key = Some(stored_key(&config.state_dir)?);
    }
    let core = Core::open_with_limiter(
        config.core.clone(),
        config.state_dir.join(DATABASE),
        waymark::rate_limit::RateLimiter::new(Default::default()),
    )
    .await
    .map_err(|error| io::Error::other(error.reason))?;
    let result = run_components(
        &config,
        &core,
        cloudflare,
        listener,
        &directory.socket,
        stop,
        start_connector,
    )
    .await;
    let shutdown = core
        .shutdown()
        .await
        .map_err(|error| io::Error::other(error.reason));
    drop(core);
    drop(directory);
    result.and(shutdown)
}
/// Start every Core component on the private socket, then supervise them until `stop`, a Core
/// failure, or the first component exit.
async fn run_components<F>(
    config: &Config,
    core: &Core,
    cloudflare: cloudflare_api::Cloudflare,
    listener: UnixListener,
    socket: &std::path::Path,
    stop: CancellationToken,
    start_connector: F,
) -> io::Result<()>
where
    F: FnOnce(ConnectorConfig, CancellationToken) -> BoxFuture<'static, io::Result<()>>
        + Send
        + 'static,
{
    initialize_authentication(config, core).await?;
    let service = format!("unix:{}", socket.display());
    let cloudflare_config = CloudflareConfig {
        account_id: config.account_id.clone(),
        zone_id: config.zone_id.clone(),
        proxy_service: service.clone(),
    };
    core.start_cloudflare(cloudflare_config, cloudflare)
        .await
        .map_err(|error| io::Error::other(error.reason))?;
    let access_token = core
        .bootstrap_local("Core", None)
        .await
        .map_err(|error| io::Error::other(error.reason))?;
    let (runner, proxy, source) = waymark::proxy::ProxyRunner::new(
        waymark::interconnect::in_process_core(core.clone(), access_token),
        core.rate_limiter(),
        waymark::proxy::ProxyConfig {
            management_hostname: config.core.hostname.clone(),
        },
    )
    .map_err(io::Error::other)?;
    let management = dashboard::router(core.clone());
    let router = tunnel_router(config.core.hostname.clone(), management, proxy.router());
    let docker =
        waymark::docker::DockerSource::new(config.docker.clone()).map_err(io::Error::other)?;
    let mut tasks = tokio::task::JoinSet::new();
    let server_stop = stop.clone();
    tasks.spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(server_stop.cancelled_owned())
            .await
    });
    let proxy_stop = stop.clone();
    tasks.spawn(async move { runner.run(proxy_stop).await.map_err(io::Error::other) });
    let docker_stop = stop.clone();
    tasks.spawn(async move {
        docker
            .run(source, docker_stop)
            .await
            .map_err(io::Error::other)
    });
    let network_core = core.clone();
    let network_stop = stop.clone();
    tasks.spawn(async move {
        run_tunnel_connector(
            network_core,
            service,
            CONNECTOR_RETRY,
            network_stop,
            start_connector,
        )
        .await
    });
    tracing::info!(
        url = %format!("https://{}", config.core.hostname),
        "Core is starting through Cloudflare Tunnel"
    );
    let outcome = supervise(core, &stop, &mut tasks).await;
    stop.cancel();
    // Close authenticated Interconnect transports before waiting for HTTP requests to finish.
    let shutdown = core
        .shutdown()
        .await
        .map_err(|error| io::Error::other(error.reason));
    let cleanup = drain(tasks).await;
    outcome.and(shutdown).and(cleanup)
}

async fn initialize_authentication(config: &Config, core: &Core) -> io::Result<()> {
    let account = core
        .initialize_authentication(
            config.encryption_key.clone().expect("resolved at start"),
            Default::default(),
        )
        .await
        .map_err(io::Error::other)?;
    if let Some(account) = account {
        println!(
            "Initial administrator: {}\nInitial password: {}",
            account.name,
            account.password.as_str()
        );
        io::stdout().flush()?;
    }
    Ok(())
}

/// Route the management hostname to the dashboard and every other hostname to the proxy.
/// Requests on this socket come only from the embedded tunnel connector.
fn tunnel_router(management_hostname: String, management: Router, proxy: Router) -> Router {
    Router::new()
        .fallback(move |request: axum::extract::Request| {
            let management = management.clone();
            let proxy = proxy.clone();
            let is_management = request_host(&request)
                .is_some_and(|host| host.eq_ignore_ascii_case(&management_hostname));
            async move {
                if is_management {
                    management.oneshot(request).await
                } else {
                    proxy.oneshot(request).await
                }
            }
        })
        .layer(middleware::from_fn(
            |mut request: axum::extract::Request, next: middleware::Next| async move {
                // This socket is private to the embedded connector; HTTP headers cannot opt into this trust.
                request
                    .extensions_mut()
                    .insert(waymark::rate_limit::TunnelRequest {
                        peer: "127.0.0.1:0".parse().unwrap(),
                    });
                next.run(request).await
            },
        ))
}

fn request_host(request: &axum::extract::Request) -> Option<String> {
    let mut hosts = request.headers().get_all(http::header::HOST).iter();
    let value = hosts.next()?.to_str().ok()?;
    if hosts.next().is_some() || value.contains('@') {
        return None;
    }
    let authority = value.parse::<http::uri::Authority>().ok()?;
    Some(authority.host().to_owned())
}

type ComponentTasks = tokio::task::JoinSet<io::Result<()>>;

/// Wait for `stop`, Core failure, or the first component to exit.
async fn supervise(
    core: &Core,
    stop: &CancellationToken,
    tasks: &mut ComponentTasks,
) -> io::Result<()> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => Ok(()),
        error = core.wait_stopped() => error.map_err(|error| io::Error::other(error.reason)),
        result = tasks.join_next() => component_exit(result),
    }
}

/// Components run until stopped, so any exit while Core is running is an error.
fn component_exit(
    result: Option<Result<io::Result<()>, tokio::task::JoinError>>,
) -> io::Result<()> {
    match result {
        Some(Ok(Ok(()))) => Err(io::Error::other("a Core component stopped unexpectedly")),
        Some(Ok(Err(error))) => Err(error),
        Some(Err(error)) => Err(io::Error::other(error)),
        None => Ok(()),
    }
}

/// Wait for every component after `stop`; report the first cleanup failure.
async fn drain(mut tasks: ComponentTasks) -> io::Result<()> {
    let mut cleanup = Ok(());
    while let Some(result) = tasks.join_next().await {
        if let Err(error) = result.map_err(io::Error::other).and_then(|result| result) {
            tracing::warn!(%error, "Core component cleanup failed");
            if cleanup.is_ok() {
                cleanup = Err(error);
            }
        }
    }
    cleanup
}

async fn run_tunnel_connector<F>(
    core: Core,
    service: String,
    retry: Duration,
    stop: CancellationToken,
    start_connector: F,
) -> io::Result<()>
where
    F: FnOnce(ConnectorConfig, CancellationToken) -> BoxFuture<'static, io::Result<()>>,
{
    let tunnel = loop {
        let result = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            result = core.management_tunnel() => result,
        };
        match result {
            Ok(tunnel) => break tunnel,
            Err(error)
                if matches!(
                    error.code,
                    waymark::protocol::ErrorCode::Unavailable
                        | waymark::protocol::ErrorCode::ResourceExhausted
                ) =>
            {
                tracing::warn!(
                    reason = %error.reason,
                    "Cloudflare provisioning unavailable; retrying"
                );
            }
            Err(error) => return Err(io::Error::other(error.reason)),
        }
        tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            _ = tokio::time::sleep(retry) => (),
        }
    };
    start_connector(
        ConnectorConfig {
            token: tunnel.token,
            service,
        },
        stop,
    )
    .await
}
pub(crate) fn connector(
    config: ConnectorConfig,
    stop: CancellationToken,
) -> BoxFuture<'static, io::Result<()>> {
    Box::pin(async move {
        let connector = cloudflared::Connector::start(config, &stop).map_err(io::Error::other)?;
        connector.run(&stop).await.map_err(io::Error::other)?;
        if stop.is_cancelled() {
            Ok(())
        } else {
            Err(io::Error::other("Cloudflare connector stopped"))
        }
    })
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
#[path = "tests.rs"]
mod tests;
