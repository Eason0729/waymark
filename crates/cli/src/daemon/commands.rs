//! Foreground Devkit commands supervise local processes and retain their daemon IPC stream.
use super::{
    DaemonCommand,
    config::{DevkitConfig, ServiceConfig},
};
use std::{io, path::Path, process::Stdio, time::Duration};
use tokio_util::sync::CancellationToken;

pub(crate) async fn proxy(
    state: &Path,
    service: ServiceConfig,
    stop: CancellationToken,
) -> io::Result<()> {
    run(state, vec![service], stop).await
}

async fn run(
    state: &Path,
    services: Vec<ServiceConfig>,
    stop: CancellationToken,
) -> io::Result<()> {
    let mut command = tokio::select! {
        biased;
        _ = stop.cancelled() => return Ok(()),
        command = DaemonCommand::start(state, services.clone()) => command?,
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

pub(crate) async fn start(
    state: &Path,
    config_path: &Path,
    stop: CancellationToken,
) -> io::Result<()> {
    let config: DevkitConfig =
        serde_json::from_slice(&std::fs::read(config_path)?).map_err(io::Error::other)?;
    config.validate()?;
    let state = std::fs::canonicalize(state)?;
    super::lifecycle::RuntimeDirectory::for_installation(&state)?;
    let directory = std::fs::canonicalize(config_path)?
        .parent()
        .expect("config file parent")
        .to_owned();
    let services = config
        .processes
        .iter()
        .flat_map(|process| process.services.clone())
        .collect();
    let children_stop = CancellationToken::new();
    let mut processes = tokio::task::JoinSet::new();
    let outcome = async {
        for process in config.processes {
            let mut command = tokio::process::Command::new(&process.command[0]);
            command.args(&process.command[1..]).current_dir(process.directory.map(|path| directory.join(path)).unwrap_or_else(|| directory.clone()))
                .stdin(Stdio::null()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).process_group(0).kill_on_drop(true);
            let mut child = command.spawn()?;
            let group = rustix::process::Pid::from_raw(child.id().expect("spawned PID") as i32).expect("positive PID");
            let cancel = children_stop.clone();
            processes.spawn(async move {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::TERM);
                        if tokio::time::timeout(Duration::from_secs(3), child.wait()).await.is_err() {
                            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
                            let _ = child.wait().await;
                        }
                        Ok(())
                    },
                    status = child.wait() => {
                        let status = status?;
                        if status.success() { Ok(()) } else { Err(io::Error::other(format!("local process exited with {status}"))) }
                    },
                }
            });
        }
        let command_stop = CancellationToken::new();
        let command = run(&state, services, command_stop.clone());
        tokio::pin!(command);
        tokio::select! {
            biased;
            _ = stop.cancelled() => { command_stop.cancel(); command.await },
            result = &mut command => result,
            result = processes.join_next() => {
                command_stop.cancel();
                let cleanup = command.await;
                result.expect("configured processes").map_err(io::Error::other)?.and(cleanup)
            },
        }
    }.await;
    children_stop.cancel();
    while let Some(result) = processes.join_next().await {
        // Always reap every child, including failures partway through spawning the list.
        let _ = result;
    }
    outcome
}
