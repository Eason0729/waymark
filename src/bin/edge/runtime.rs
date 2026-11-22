//! Own Docker discovery, proxy and tunnel lifetimes under Edge's shutdown token.
use std::path::Path;
use tokio_util::sync::CancellationToken;
use waymark::interconnect::installation::Installation;

pub(crate) async fn run(
    state_file: &Path,
    docker_socket: &Path,
    cancellation: CancellationToken,
) -> Result<(), Box<dyn std::error::Error>> {
    let installation = Installation::load(state_file)?;
    let hostname = installation
        .core_url()
        .host_str()
        .expect("validated origin")
        .to_owned();
    let api = waymark::interconnect::Connector::for_installation(installation)?;
    let (runner, _proxy, source) = waymark::proxy::ProxyRunner::new(
        api,
        waymark::rate_limit::RateLimiter::default(),
        waymark::proxy::ProxyConfig {
            management_hostname: hostname,
        },
    )?;
    let docker = waymark::docker::DockerSource::new(waymark::docker::DockerConfig {
        socket_path: docker_socket.to_owned(),
        ..Default::default()
    })?;
    let discovery = docker.run(source, cancellation.clone());
    let proxy = runner.run_with_tunnel(cancellation.clone());
    supervise(discovery, proxy, cancellation).await
}

async fn supervise(
    discovery: impl std::future::Future<Output = Result<(), waymark::docker::Error>>,
    proxy: impl std::future::Future<Output = Result<(), waymark::protocol::OperationError>>,
    cancellation: CancellationToken,
) -> Result<(), Box<dyn std::error::Error>> {
    tokio::pin!(discovery, proxy);
    // Both futures finish before returning, including failures during startup.
    let unexpected = tokio::select! {
        biased;
        result = &mut discovery => {
            let unexpected = !cancellation.is_cancelled();
            cancellation.cancel();
            let proxy = proxy.await;
            result?;
            proxy?;
            unexpected.then_some("Edge Docker discovery stopped unexpectedly")
        }
        result = &mut proxy => {
            let unexpected = !cancellation.is_cancelled();
            cancellation.cancel();
            let discovery = discovery.await;
            result?;
            discovery?;
            unexpected.then_some("Edge proxy stopped unexpectedly")
        }
    };
    if let Some(message) = unexpected {
        return Err(std::io::Error::other(message).into());
    }
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use waymark::protocol::{ErrorCode, OperationError};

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
        assert!(supervise(discovery, proxy, stop.clone()).await.is_err());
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
        let discovery = async { Err(waymark::docker::Error::Response("observation_failed")) };
        assert!(supervise(discovery, proxy, stop.clone()).await.is_err());
        assert!(stop.is_cancelled());
        assert!(cleanup.load(Ordering::SeqCst));
    }
}
