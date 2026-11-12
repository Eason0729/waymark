//! A foreground Devkit command retains its daemon IPC stream while its services run.
use super::{DaemonCommand, config::ServiceConfig};
use std::{io, path::Path};
use tokio_util::sync::CancellationToken;

/// Expose `services` through the shared daemon until `stop` or the daemon ends.
pub(crate) async fn proxy(
    state: &Path,
    log_filter: &str,
    services: Vec<ServiceConfig>,
    stop: CancellationToken,
) -> io::Result<()> {
    match attach(state, log_filter, &services, &stop).await? {
        Some(command) => serve(command, &services, &stop).await,
        None => Ok(()),
    }
}

/// Register `services` with the shared daemon; `None` once `stop` interrupts.
pub(crate) async fn attach(
    state: &Path,
    log_filter: &str,
    services: &[ServiceConfig],
    stop: &CancellationToken,
) -> io::Result<Option<DaemonCommand>> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => Ok(None),
        command = DaemonCommand::start(state, log_filter, services.to_vec()) => command.map(Some),
    }
}

/// Run attached `services` until `stop` or the daemon ends.
pub(crate) async fn serve(
    mut command: DaemonCommand,
    services: &[ServiceConfig],
    stop: &CancellationToken,
) -> io::Result<()> {
    eprintln!("Starting Devkit services...");
    let result = tokio::select! {
        biased;
        _ = stop.cancelled() => Ok(()),
        result = async {
            command.ready().await?;
            for service in services {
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
