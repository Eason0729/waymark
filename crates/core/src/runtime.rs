//! Own persistent state, one Unix listener, Docker observation and the assigned connector.
use crate::config::Config;
use axum::{Router, body::Body, middleware, response::Response, routing::get};
use cloudflared::{ConnectorConfig, ConnectorEvent};
use futures_util::future::BoxFuture;
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    time::Duration,
};
use tokio::net::UnixListener;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use waymark_management::{CloudflareConfig, Core};

mod assets {
    include!(concat!(env!("OUT_DIR"), "/assets.rs"));
}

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
            .open(config.state_dir.join("core.lock"))?;
        lock.try_lock()
            .map_err(|_| io::Error::other("Core state directory is already in use"))?;
        let socket = config
            .socket
            .clone()
            .unwrap_or_else(|| config.state_dir.join("core.sock"));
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
fn private_directory(path: &std::path::Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::getuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::other(format!(
            "{} must be a private directory owned by Core's user",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) async fn start<F>(
    config: Config,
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
    let core = Core::open_with_limiter(
        config.core.clone(),
        config.state_dir.join("core.db"),
        waymark_http::RateLimiter::new(config.rate_limits.clone()),
    )
    .await
    .map_err(io::Error::other)?;
    let result = initialize(
        &config,
        &core,
        cloudflare,
        listener,
        &directory.socket,
        stop,
        start_connector,
    )
    .await;
    let shutdown = core.shutdown().await.map_err(io::Error::other);
    drop(core);
    drop(directory);
    result.and(shutdown)
}
async fn initialize<F>(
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
    if let Some(account) = core
        .initialize_authentication(config.authentication.clone())
        .await
        .map_err(io::Error::other)?
    {
        println!(
            "Initial administrator: {}\nInitial password: {}",
            account.name,
            account.password.as_str()
        );
        io::stdout().flush()?;
    }
    let service = format!("unix:{}", socket.display());
    core.start_provider(
        CloudflareConfig {
            account_id: config.account_id.clone(),
            zone_id: config.zone_id.clone(),
            proxy_service: service.clone(),
        },
        cloudflare,
    )
    .await
    .map_err(io::Error::other)?;
    let credential = core
        .bootstrap_local("Core", None)
        .await
        .map_err(io::Error::other)?;
    let (client, proxy, source) = waymark_proxy::InterconnectClient::new(
        waymark_interconnect::in_process(core.clone()),
        credential,
        core.rate_limiter(),
        waymark_proxy::ProxyConfig {
            core_hostname: config.core.hostname.clone(),
        },
    )
    .map_err(io::Error::other)?;
    let management = dashboard(core.clone(), config.dashboard_dir.as_deref())?;
    let proxy = proxy.router();
    let hostname = config.core.hostname.clone();
    let router = Router::new()
        .fallback(move |request: axum::extract::Request| {
            let management = management.clone();
            let proxy = proxy.clone();
            let hostname = hostname.clone();
            async move {
                let is_management = request
                    .headers()
                    .get(http::header::HOST)
                    .and_then(|h| h.to_str().ok())
                    .and_then(|h| h.parse::<http::uri::Authority>().ok())
                    .is_some_and(|h| h.host() == hostname);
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
                    .insert(waymark_http::TunnelRequest {
                        peer: "127.0.0.1:0".parse().unwrap(),
                    });
                next.run(request).await
            },
        ));
    let docker =
        waymark_docker::DockerSource::new(config.docker.clone()).map_err(io::Error::other)?;
    let mut diagnostics = docker.diagnostics();
    let mut diagnostics_open = true;
    let mut tasks = tokio::task::JoinSet::new();
    let server_stop = stop.clone();
    tasks.spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(server_stop.cancelled_owned())
            .await
    });
    let proxy_stop = stop.clone();
    tasks.spawn(async move { client.run(proxy_stop).await.map_err(io::Error::other) });
    let docker_stop = stop.clone();
    tasks.spawn(async move {
        docker
            .run(source, docker_stop)
            .await
            .map_err(io::Error::other)
    });
    let network_core = core.clone();
    let network_stop = stop.clone();
    let retry = config.retry;
    tasks.spawn(async move {
        network(network_core, service, retry, network_stop, start_connector).await
    });
    tracing::info!(url=%format!("https://{}",config.core.hostname),"Core is starting through Cloudflare Tunnel");
    let outcome = loop {
        tokio::select! {
            biased;
            _=stop.cancelled()=>break Ok(()),
            error=core.wait_stopped()=>break error.map_err(io::Error::other),
            changed=diagnostics.changed(), if diagnostics_open => match changed {
                Ok(()) => for diagnostic in diagnostics.borrow_and_update().iter() { tracing::warn!(message=%diagnostic.message,"Docker observation"); },
                Err(_) => diagnostics_open = false,
            },
            result=tasks.join_next()=>break match result {
                Some(Ok(Ok(())))=>Err(io::Error::other("a Core component stopped unexpectedly")),
                Some(Ok(Err(error)))=>Err(error),
                Some(Err(error))=>Err(io::Error::other(error)),
                None=>Ok(()),
            },
        }
    };
    stop.cancel();
    // Close authenticated Interconnect transports before waiting for HTTP requests to finish.
    let shutdown = core.shutdown().await.map_err(io::Error::other);
    let mut cleanup = Ok(());
    while let Some(result) = tasks.join_next().await {
        if let Err(error) = result.map_err(io::Error::other).and_then(|result| result) {
            tracing::warn!(%error,"Core component cleanup failed");
            if cleanup.is_ok() {
                cleanup = Err(error);
            }
        }
    }
    outcome.and(shutdown).and(cleanup)
}
fn dashboard(core: Core, directory: Option<&std::path::Path>) -> io::Result<Router> {
    let api = waymark_management::http::router(core.clone()).merge(waymark_interconnect::router(
        core.clone(),
        core.rate_limiter(),
    ));
    if let Some(directory) = directory {
        return waymark_management::http::frontend_from_directory(core, api, directory);
    }
    let mut files = Router::new();
    let mut index = None;
    for &(path, mime, bytes) in assets::ASSETS {
        if path == "/index.html" {
            index = Some(bytes);
        }
        files = files.route(
            path,
            get(move || async move {
                Response::builder()
                    .header(http::header::CONTENT_TYPE, mime)
                    .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                    .body(Body::from(bytes))
                    .unwrap()
            }),
        );
    }
    Ok(waymark_management::http::frontend(
        core,
        api,
        files,
        index.ok_or_else(|| io::Error::other("bundled dashboard index missing"))?,
    ))
}
async fn network<F>(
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
        let result = tokio::select! {biased;_=stop.cancelled()=>return Ok(()),result=core.management_tunnel()=>result};
        match result {
            Ok(tunnel) => break tunnel,
            Err(error)
                if matches!(
                    error.code,
                    waymark_protocol::ErrorCode::Unavailable
                        | waymark_protocol::ErrorCode::ResourceExhausted
                ) =>
            {
                tracing::warn!(reason=%error.reason,"Cloudflare provisioning unavailable; retrying")
            }
            Err(error) => return Err(io::Error::other(error)),
        }
        tokio::select! {biased;_=stop.cancelled()=>return Ok(()),_=tokio::time::sleep(retry)=>()}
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
        let mut connector =
            cloudflared::Connector::start(config, &stop).map_err(io::Error::other)?;
        let mut events = connector.subscribe();
        loop {
            tokio::select! {
                biased;
                _=stop.cancelled()=>return connector.shutdown().await.map_err(io::Error::other),
                result=connector.wait()=>return result.map_err(io::Error::other).and_then(|()|Err(io::Error::other("Cloudflare connector stopped"))),
                changed=events.changed()=>if changed.is_ok() {
                    match *events.borrow_and_update() {
                        ConnectorEvent::Connected{connections}=>tracing::info!(connections,"Cloudflare tunnel connected"),
                        ConnectorEvent::Disconnected=>tracing::warn!("Cloudflare tunnel disconnected; connector is reconnecting"),
                        _=>(),
                    }
                }
            }
        }
    })
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
