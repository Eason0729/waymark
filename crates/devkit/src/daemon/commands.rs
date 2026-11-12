//! A foreground Devkit command retains its daemon IPC stream while its services run.
use super::{DaemonCommand, config::ServiceConfig};
use std::{io, path::Path};
use tokio_util::sync::CancellationToken;

/// Expose `service` through the shared daemon until `stop` or the daemon ends.
pub(crate) async fn proxy(
    state: &Path,
    log_filter: &str,
    service: ServiceConfig,
    stop: CancellationToken,
) -> io::Result<()> {
    let services = vec![service];
    let mut command = tokio::select! {
        biased;
        _ = stop.cancelled() => return Ok(()),
        command = DaemonCommand::start(state, log_filter, services.clone()) => command?,
    };
    eprintln!("Starting Devkit services...");
    let result = tokio::select! {
        biased;
        _ = stop.cancelled() => Ok(()),
        result = async {
            command.ready().await?;
            for service in &services {
                println!(
                    "Serving label {} path {} from http://{}",
                    service.label,
                    service.path,
                    service.address()
                );
            }
            command.disconnected().await
        } => result,
    };
    if result.is_ok() {
        command.stop().await
    } else {
        result
    }
}
