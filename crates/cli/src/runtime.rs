//! Own Docker discovery, proxy and tunnel lifetimes under Edge's shutdown token.
use std::path::Path;
use tokio_util::sync::CancellationToken;
use waymark_interconnect::installation::Installation;

pub(super) async fn start(
    path: &Path,
    socket: &Path,
    cancellation: CancellationToken,
) -> Result<(), Box<dyn std::error::Error>> {
    let installation = Installation::load(path)?;
    let hostname = installation
        .core_url()
        .host_str()
        .expect("validated origin")
        .to_owned();
    let (api, access_token) = tokio::select! {
        biased;
        _ = cancellation.cancelled() => return Ok(()),
        result = waymark_interconnect::connect_installation(installation) => result?,
    };
    let (client, _proxy, source) = waymark_proxy::InterconnectClient::new(
        api,
        access_token,
        waymark_http::RateLimiter::default(),
        waymark_proxy::ProxyConfig {
            core_hostname: hostname,
        },
    )?;
    let docker = waymark_docker::DockerSource::new(waymark_docker::DockerConfig {
        socket_path: socket.to_owned(),
        ..Default::default()
    })?;
    let diagnostics = docker.diagnostics();
    let discovery = docker.run(source, cancellation.clone());
    let proxy = client.run_with_tunnel(cancellation.clone());
    supervise(discovery, proxy, diagnostics, cancellation).await
}

async fn supervise(
    discovery: impl std::future::Future<Output = Result<(), waymark_docker::Error>>,
    proxy: impl std::future::Future<Output = Result<(), waymark_protocol::OperationError>>,
    mut diagnostics: tokio::sync::watch::Receiver<Vec<waymark_docker::Diagnostic>>,
    cancellation: CancellationToken,
) -> Result<(), Box<dyn std::error::Error>> {
    tokio::pin!(discovery, proxy);
    // Both futures finish before returning, including failures during startup.
    loop {
        tokio::select! {
            biased;
            result = &mut discovery => {
                cancellation.cancel();
                let proxy = proxy.await;
                result?; proxy?; return Ok(());
            }
            result = &mut proxy => {
                cancellation.cancel();
                let discovery = discovery.await;
                result?; discovery?; return Ok(());
            }
            changed = diagnostics.changed() => {
                if changed.is_ok() {
                    for diagnostic in diagnostics.borrow_and_update().iter() { eprintln!("Docker: {}", diagnostic.message); }
                }
            }
        }
    }
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use waymark_protocol::{ErrorCode, OperationError};

    #[tokio::test]
    async fn a_proxy_failure_cancels_discovery_and_waits_for_cleanup() {
        let stop = CancellationToken::new();
        let cleanup = Arc::new(AtomicBool::new(false));
        let finished = cleanup.clone();
        let discovery_stop = stop.clone();
        let discovery = async move {
            discovery_stop.cancelled().await;
            finished.store(true, Ordering::SeqCst);
            Ok(())
        };
        let proxy = async { Err(OperationError::new(ErrorCode::Unavailable, "tunnel_failed")) };
        let (_diagnostics, receiver) = tokio::sync::watch::channel(Vec::new());
        assert!(
            supervise(discovery, proxy, receiver, stop.clone())
                .await
                .is_err()
        );
        assert!(stop.is_cancelled());
        assert!(cleanup.load(Ordering::SeqCst));
    }
    #[tokio::test]
    async fn a_discovery_failure_cancels_the_proxy_and_waits_for_cleanup() {
        let stop = CancellationToken::new();
        let cleanup = Arc::new(AtomicBool::new(false));
        let finished = cleanup.clone();
        let proxy_stop = stop.clone();
        let proxy = async move {
            proxy_stop.cancelled().await;
            finished.store(true, Ordering::SeqCst);
            Ok(())
        };
        let discovery = async { Err(waymark_docker::Error::Response("observation_failed")) };
        let (_diagnostics, receiver) = tokio::sync::watch::channel(Vec::new());
        assert!(
            supervise(discovery, proxy, receiver, stop.clone())
                .await
                .is_err()
        );
        assert!(stop.is_cancelled());
        assert!(cleanup.load(Ordering::SeqCst));
    }
}
