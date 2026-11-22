//! A foreground Devkit command retains its daemon IPC stream while its services run.
use super::{DaemonCommand, config::ServiceConfig};
use std::{
    io::{self, Write},
    path::Path,
    time::Duration,
};
use tokio_util::sync::CancellationToken;

/// Expose `services` through the shared daemon until `stop` or the daemon ends.
pub(crate) async fn proxy(
    state: &Path,
    log_filter: &str,
    services: Vec<ServiceConfig>,
    stop: CancellationToken,
) -> io::Result<()> {
    let Some(command) = attach(state, log_filter, &services, &stop).await? else {
        return Ok(());
    };
    let Some(command) = ready(command, &stop).await? else {
        return Ok(());
    };
    serve(command, &services, &stop).await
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

/// Wait for Core to accept the services before the foreground command proceeds.
pub(crate) async fn ready(
    mut command: DaemonCommand,
    stop: &CancellationToken,
) -> io::Result<Option<DaemonCommand>> {
    eprintln!("Starting Devkit services...");
    tokio::select! {
        biased;
        _ = stop.cancelled() => {
            stop_command(command).await?;
            Ok(None)
        }
        result = command.ready() => result.map(|()| Some(command)),
    }
}

pub(crate) async fn serve(
    mut command: DaemonCommand,
    services: &[ServiceConfig],
    stop: &CancellationToken,
) -> io::Result<()> {
    for service in services {
        println!(
            "Serving label {} path {} from {}",
            service.label, service.path, service.backend
        );
    }
    let _ = io::stdout().flush();
    tokio::select! {
        biased;
        _ = stop.cancelled() => stop_command(command).await,
        result = command.disconnected() => result,
    }
}

async fn stop_command(command: DaemonCommand) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), command.stop())
        .await
        .map_err(|_| io::Error::other("timed out waiting for Devkit daemon to stop service"))?
}
