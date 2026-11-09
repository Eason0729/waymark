//! Serialize command attachment, backend inventory updates, and final daemon shutdown.
use super::{
    config::ServiceConfig,
    ipc::{self, Command, Response},
    lifecycle::RuntimeDirectory,
};
use std::{collections::BTreeMap, fs::File, future::Future, io, net::SocketAddr, path::PathBuf};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{mpsc, oneshot},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use waymark_proxy::{ApplicationInstance, ApplicationSource, BackendRef, Proxy};

enum Event {
    Start {
        id: u64,
        state: PathBuf,
        services: Vec<ServiceConfig>,
        reply: oneshot::Sender<io::Result<()>>,
    },
    End {
        id: u64,
        reply: Option<oneshot::Sender<()>>,
    },
}
struct RunningCommand {
    services: Vec<ServiceConfig>,
    responses: mpsc::Sender<Response>,
    cancellation: CancellationToken,
    attached: bool,
}

pub(super) async fn serve(
    listener: UnixListener,
    directory: RuntimeDirectory,
    owner: File,
    state: PathBuf,
    cancellation: CancellationToken,
    runtime: impl Future<Output = io::Result<()>>,
    mut proxy_ready: oneshot::Receiver<(Proxy, ApplicationSource)>,
) -> io::Result<()> {
    let tasks = TaskTracker::new();
    let (sender, mut events) = mpsc::channel(128);
    let mut commands = BTreeMap::<u64, RunningCommand>::new();
    let mut backends = BTreeMap::<SocketAddr, BackendRef>::new();
    let mut proxy = None;
    let mut source = None;
    let mut next_id = 0;
    let mut idle = Box::pin(directory.lock_lifecycle());
    let mut idle_pending = true;
    let mut shutdown_lock = None;
    tokio::pin!(runtime);
    let mut runtime_finished = false;
    let result = loop {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => break Ok(()),
            outcome = &mut runtime => {
                runtime_finished = true;
                break outcome.and_then(|()| Err(io::Error::other("Devkit proxy stopped")));
            },
            ready = &mut proxy_ready, if source.is_none() => match ready {
                Ok((p, mut s)) => {
                    if let Err(error) = replace_inventory(&mut s, &commands, &mut backends) { break Err(error); }
                    for command in commands.values().filter(|command| command.attached) {
                        report_ready(&tasks, &p, command, &backends);
                    }
                    proxy = Some(p); source = Some(s);
                },
                Err(_) => break Err(io::Error::other("Devkit proxy startup failed")),
            },
            event = events.recv() => match event.expect("daemon owns event sender") {
                Event::Start { id, state: requested_state, services, reply } => {
                    let result = (|| {
                        if requested_state != state { return Err(io::Error::other("this installation daemon is using another state file")); }
                        validate_services(&commands, &services)?;
                        let command = commands.get_mut(&id).ok_or_else(|| io::Error::other("command disconnected"))?;
                        command.services = services; command.attached = true;
                        if let Some(source) = source.as_mut() { replace_inventory(source, &commands, &mut backends)?; }
                        Ok(())
                    })();
                    if result.is_ok() && let Some(proxy) = &proxy { report_ready(&tasks, proxy, &commands[&id], &backends); }
                    let _ = reply.send(result);
                },
                Event::End { id, reply } => {
                    if let Some(command) = commands.remove(&id) { command.cancellation.cancel(); }
                    if let Some(source) = source.as_mut() && let Err(error) = replace_inventory(source, &commands, &mut backends) { break Err(error); }
                    if commands.is_empty() && !idle_pending { idle = Box::pin(directory.lock_lifecycle()); idle_pending = true; }
                    if let Some(reply) = reply { let _ = reply.send(()); }
                },
            },
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    if !stream.peer_cred().is_ok_and(|peer| peer.uid() == rustix::process::getuid().as_raw()) { continue; }
                    next_id += 1;
                    let id = next_id;
                    let (responses, output) = mpsc::channel(8);
                    let stop = cancellation.child_token();
                    commands.insert(id, RunningCommand { services: vec![], responses, cancellation: stop.clone(), attached: false });
                    let sender = sender.clone();
                    tasks.spawn(async move { connection(stream, id, sender, output, stop).await; });
                },
                Err(error) => break Err(error),
            },
            lock = &mut idle, if idle_pending => {
                idle_pending = false;
                match lock {
                    Ok(lock) if commands.is_empty() => { shutdown_lock = Some(lock); break Ok(()); },
                    Ok(lock) => drop(lock),
                    Err(error) => break Err(error),
                }
            },
        }
    };
    // The final emptiness check and all resource cleanup run under the lifecycle lock.
    // Error/signal shutdown also acquires it; IPC remains responsive until cancellation.
    cancellation.cancel();
    drop(idle);
    if let Err(error) = &result {
        for command in commands.values() {
            let _ = command.responses.try_send(Response::Error {
                message: error.to_string(),
            });
        }
    }
    drop(listener);
    drop(events);
    for command in commands.values() {
        command.cancellation.cancel();
    }
    tasks.close();
    tasks.wait().await;
    drop(commands);
    drop(source);
    drop(proxy);
    let runtime_result = if runtime_finished {
        Ok(())
    } else {
        runtime.await
    };
    // On failure, existing clients have now disconnected and released any startup lock.
    if shutdown_lock.is_none() {
        shutdown_lock = Some(directory.lock_lifecycle().await?);
    }
    match std::fs::remove_file(directory.socket()) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    drop(owner);
    drop(shutdown_lock);
    result.and(runtime_result)
}

fn validate_services(
    commands: &BTreeMap<u64, RunningCommand>,
    services: &[ServiceConfig],
) -> io::Result<()> {
    let mut configured = BTreeMap::new();
    for command in commands.values() {
        for service in &command.services {
            configured.insert(
                (&service.hostname, &service.path),
                (service.port, &service.authorization),
            );
        }
    }
    let mut local = std::collections::BTreeSet::new();
    for service in services {
        service.validate()?;
        let key = (&service.hostname, &service.path);
        if !local.insert(key) {
            return Err(io::Error::other("duplicate service address in command"));
        }
        if configured
            .get(&key)
            .is_some_and(|old| *old != (service.port, &service.authorization))
        {
            return Err(io::Error::other(
                "service address is already running with different settings",
            ));
        }
    }
    Ok(())
}
fn replace_inventory(
    source: &mut ApplicationSource,
    commands: &BTreeMap<u64, RunningCommand>,
    backends: &mut BTreeMap<SocketAddr, BackendRef>,
) -> io::Result<()> {
    let mut instances = Vec::new();
    let mut used = std::collections::BTreeSet::new();
    for (id, command) in commands.iter().filter(|(_, command)| command.attached) {
        let services = command
            .services
            .iter()
            .map(|config| {
                used.insert(config.address());
                config.service(
                    backends
                        .entry(config.address())
                        .or_insert_with(|| BackendRef::tcp(config.address()))
                        .clone(),
                )
            })
            .collect::<io::Result<Vec<_>>>()?;
        instances.push(ApplicationInstance {
            instance_id: id.to_string(),
            services,
        });
    }
    source
        .replace_instances(instances)
        .map_err(io::Error::other)?;
    backends.retain(|address, _| used.contains(address));
    Ok(())
}
fn report_ready(
    tasks: &TaskTracker,
    proxy: &Proxy,
    command: &RunningCommand,
    backends: &BTreeMap<SocketAddr, BackendRef>,
) {
    let services = command
        .services
        .iter()
        .map(|config| config.service(backends[&config.address()].clone()))
        .collect::<io::Result<Vec<_>>>();
    let responses = command.responses.clone();
    let cancel = command.cancellation.clone();
    let proxy = proxy.clone();
    tasks.spawn(async move {
        let result = match services {
            Ok(services) => tokio::select! { biased; _ = cancel.cancelled() => return, result = proxy.wait_for_services(&services) => result.map_err(io::Error::other) },
            Err(error) => Err(error),
        };
        let response = match result { Ok(()) => Response::Ready, Err(error) => Response::Error { message: error.to_string() } };
        let _ = responses.send(response).await;
    });
}

async fn connection(
    stream: UnixStream,
    id: u64,
    events: mpsc::Sender<Event>,
    mut responses: mpsc::Receiver<Response>,
    cancellation: CancellationToken,
) {
    let (read, mut write) = stream.into_split();
    let mut read = ipc::reader(read);
    let result = connection_messages(
        &mut read,
        &mut write,
        id,
        &events,
        &mut responses,
        &cancellation,
    )
    .await;
    if let Err(error) = result {
        let _ = ipc::write(
            &mut write,
            &Response::Error {
                message: error.to_string(),
            },
        )
        .await;
    }
    let _ = events.send(Event::End { id, reply: None }).await;
}
async fn connection_messages(
    read: &mut tokio_util::codec::FramedRead<
        tokio::net::unix::OwnedReadHalf,
        tokio_util::codec::LengthDelimitedCodec,
    >,
    write: &mut tokio::net::unix::OwnedWriteHalf,
    id: u64,
    events: &mpsc::Sender<Event>,
    responses: &mut mpsc::Receiver<Response>,
    cancellation: &CancellationToken,
) -> io::Result<()> {
    let first = tokio::select! {
        _ = cancellation.cancelled() => return Ok(()),
        first = tokio::time::timeout(std::time::Duration::from_secs(10), ipc::read::<Command>(read)) => first.map_err(io::Error::other)??,
    };
    let Some(Command::Start {
        version: ipc::VERSION,
        state,
        services,
    }) = first
    else {
        return Err(io::Error::other("incompatible Devkit IPC request"));
    };
    let (reply, accepted) = oneshot::channel();
    events
        .send(Event::Start {
            id,
            state,
            services,
            reply,
        })
        .await
        .map_err(io::Error::other)?;
    tokio::select! {
        _ = cancellation.cancelled() => return Err(io::Error::other("Devkit daemon stopped")),
        result = accepted => result.map_err(io::Error::other)??,
    }
    ipc::write(write, &Response::Attached).await?;
    loop {
        tokio::select! {
            biased;
            response = responses.recv() => if let Some(response) = response {
                let failed = matches!(response, Response::Error { .. });
                ipc::write(write, &response).await?;
                if failed { return Ok(()); }
            },
            _ = cancellation.cancelled() => return Err(io::Error::other("Devkit daemon stopped")),
            command = ipc::read::<Command>(read) => match command? {
                None => return Ok(()),
                Some(Command::Stop) => {
                    let (reply, stopped) = oneshot::channel();
                    events.send(Event::End { id, reply: Some(reply) }).await.map_err(io::Error::other)?;
                    stopped.await.map_err(io::Error::other)?;
                    ipc::write(write, &Response::Stopped).await?;
                    return Ok(());
                },
                _ => return Err(io::Error::other("unexpected Devkit IPC request")),
            }
        }
    }
}
