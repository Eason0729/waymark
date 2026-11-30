//! Serialize command attachment, backend inventory updates, and final daemon shutdown.
use super::{
    config::{Backend, ServiceConfig},
    ipc::{self, Command, Response},
    lifecycle::RuntimeDirectory,
};
use futures_util::future::BoxFuture;
use std::{
    collections::BTreeMap,
    fs::File,
    future::Future,
    io,
    path::{Path, PathBuf},
    pin::Pin,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{mpsc, oneshot},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use waymark::proxy::{ApplicationInstance, ApplicationSource, BackendRef, Proxy};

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
    let (sender, mut events) = mpsc::channel(128);
    let mut registry = CommandRegistry::new(state, sender);
    tokio::pin!(runtime);
    let exit = run_event_loop(
        &mut registry,
        &listener,
        &directory,
        &cancellation,
        runtime.as_mut(),
        &mut proxy_ready,
        &mut events,
    )
    .await;
    // The final emptiness check and all resource cleanup run under the lifecycle lock.
    // Error/signal shutdown also acquires it; IPC remains responsive until cancellation.
    if let Err(error) = &exit.result {
        registry.report_failure(error);
    }
    cancellation.cancel();
    drop(listener);
    drop(events);
    registry.close().await;
    let runtime_result = if exit.runtime_finished {
        Ok(())
    } else {
        runtime.await
    };
    // On failure, existing clients have now disconnected and released any startup lock.
    remove_socket_under_lock(&directory, owner, exit.lifecycle_lock).await?;
    exit.result.and(runtime_result)
}

/// Why the event loop stopped, and what shutdown still owns.
struct LoopExit {
    result: io::Result<()>,
    /// The proxy runtime already completed, so shutdown must not await it again.
    runtime_finished: bool,
    /// The lifecycle lock taken while idle; cleanup runs while holding it.
    lifecycle_lock: Option<File>,
}

impl LoopExit {
    fn stopped(result: io::Result<()>) -> Self {
        Self {
            result,
            runtime_finished: false,
            lifecycle_lock: None,
        }
    }
}

/// The daemon stops when the last command ends: while no command is connected, it waits
/// for the lifecycle lock and stops if still no command is connected once it holds it.
/// The event loop waits for the lock in a select branch, never inline: a starting CLI
/// holds the lock until it receives `Attached`, which needs the loop to apply its `Start`.
struct IdleShutdown<'a> {
    directory: &'a RuntimeDirectory,
    lock: BoxFuture<'a, io::Result<File>>,
    waiting: bool,
}

impl<'a> IdleShutdown<'a> {
    fn new(directory: &'a RuntimeDirectory) -> Self {
        Self {
            directory,
            lock: Box::pin(directory.lock_lifecycle()),
            waiting: true,
        }
    }

    /// Wait for the lifecycle lock again after the last command ended.
    fn rearm(&mut self) {
        if !self.waiting {
            *self = Self::new(self.directory);
        }
    }
}

/// Apply connections, command events, and proxy startup to the registry one at a time.
/// Stop on cancellation, a runtime or listener failure, or once idle under the lifecycle lock.
async fn run_event_loop<R: Future<Output = io::Result<()>>>(
    registry: &mut CommandRegistry,
    listener: &UnixListener,
    directory: &RuntimeDirectory,
    cancellation: &CancellationToken,
    mut runtime: Pin<&mut R>,
    proxy_ready: &mut oneshot::Receiver<(Proxy, ApplicationSource)>,
    events: &mut mpsc::Receiver<Event>,
) -> LoopExit {
    let mut idle = IdleShutdown::new(directory);
    loop {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => return LoopExit::stopped(Ok(())),
            outcome = runtime.as_mut() => {
                return LoopExit {
                    result: outcome.and_then(|()| Err(io::Error::other("Devkit proxy stopped"))),
                    runtime_finished: true,
                    lifecycle_lock: None,
                };
            },
            ready = &mut *proxy_ready, if !registry.has_proxy() => {
                let Ok((proxy, source)) = ready else {
                    let error = io::Error::other("Devkit proxy startup failed");
                    return LoopExit::stopped(Err(error));
                };
                if let Err(error) = registry.connect_proxy(proxy, source) {
                    return LoopExit::stopped(Err(error));
                }
            },
            event = events.recv() => match event.expect("daemon owns event sender") {
                Event::Start {
                    id,
                    state,
                    services,
                    reply,
                } => registry.attach(id, &state, services, reply),
                Event::End { id, reply } => {
                    if let Err(error) = registry.detach(id, reply) {
                        return LoopExit::stopped(Err(error));
                    }
                    if registry.is_empty() {
                        idle.rearm();
                    }
                },
            },
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => registry.register(stream, cancellation),
                Err(error) => return LoopExit::stopped(Err(error)),
            },
            lock = &mut idle.lock, if idle.waiting => {
                idle.waiting = false;
                match lock {
                    Ok(lock) if registry.is_empty() => {
                        return LoopExit {
                            result: Ok(()),
                            runtime_finished: false,
                            lifecycle_lock: Some(lock),
                        };
                    },
                    Ok(lock) => drop(lock),
                    Err(error) => return LoopExit::stopped(Err(error)),
                }
            },
        }
    }
}

/// Remove the control socket while holding the lifecycle lock, then release ownership.
async fn remove_socket_under_lock(
    directory: &RuntimeDirectory,
    owner: File,
    lifecycle_lock: Option<File>,
) -> io::Result<()> {
    let lifecycle_lock = match lifecycle_lock {
        Some(lock) => lock,
        None => directory.lock_lifecycle().await?,
    };
    match std::fs::remove_file(directory.socket()) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    drop(owner);
    drop(lifecycle_lock);
    Ok(())
}

/// The commands connected to this daemon and the backend inventory their services
/// publish to the proxy. Only the event loop changes it, so events apply in order.
struct CommandRegistry {
    /// The installation state file this daemon serves.
    state: PathBuf,
    events: mpsc::Sender<Event>,
    tasks: TaskTracker,
    commands: BTreeMap<u64, RunningCommand>,
    backends: BTreeMap<Backend, BackendRef>,
    proxy: Option<(Proxy, ApplicationSource)>,
    next_id: u64,
}

impl CommandRegistry {
    fn new(state: PathBuf, events: mpsc::Sender<Event>) -> Self {
        Self {
            state,
            events,
            tasks: TaskTracker::new(),
            commands: BTreeMap::new(),
            backends: BTreeMap::new(),
            proxy: None,
            next_id: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }

    fn has_proxy(&self) -> bool {
        self.proxy.is_some()
    }

    /// Accept a connection from the same user and serve it as a new command.
    fn register(&mut self, stream: UnixStream, cancellation: &CancellationToken) {
        let uid = rustix::process::getuid().as_raw();
        if !stream.peer_cred().is_ok_and(|peer| peer.uid() == uid) {
            return;
        }
        self.next_id += 1;
        let id = self.next_id;
        let (responses, output) = mpsc::channel(8);
        let stop = cancellation.child_token();
        self.commands.insert(
            id,
            RunningCommand {
                services: vec![],
                responses,
                cancellation: stop.clone(),
                attached: false,
            },
        );
        let events = self.events.clone();
        self.tasks
            .spawn(serve_connection(stream, id, events, output, stop));
    }

    /// Publish the current inventory to the started proxy, then report readiness
    /// to commands that attached before it started.
    fn connect_proxy(&mut self, proxy: Proxy, mut source: ApplicationSource) -> io::Result<()> {
        replace_inventory(&mut source, &self.commands, &mut self.backends)?;
        for command in self.commands.values().filter(|command| command.attached) {
            report_ready(&self.tasks, &proxy, command, &self.backends);
        }
        self.proxy = Some((proxy, source));
        Ok(())
    }

    /// Attach a command's services and reply with the outcome.
    fn attach(
        &mut self,
        id: u64,
        state: &Path,
        services: Vec<ServiceConfig>,
        reply: oneshot::Sender<io::Result<()>>,
    ) {
        let result = self.attach_services(id, state, services);
        if result.is_ok()
            && let Some((proxy, _)) = &self.proxy
        {
            report_ready(&self.tasks, proxy, &self.commands[&id], &self.backends);
        }
        let _ = reply.send(result);
    }

    fn attach_services(
        &mut self,
        id: u64,
        state: &Path,
        services: Vec<ServiceConfig>,
    ) -> io::Result<()> {
        if state != self.state.as_path() {
            return Err(io::Error::other(
                "this installation daemon is using another state file",
            ));
        }
        validate_services(&self.commands, &services)?;
        let command = self
            .commands
            .get_mut(&id)
            .ok_or_else(|| io::Error::other("command disconnected"))?;
        command.services = services;
        command.attached = true;
        self.publish_inventory()
    }

    /// Remove a command and its services, then acknowledge a requested stop.
    fn detach(&mut self, id: u64, reply: Option<oneshot::Sender<()>>) -> io::Result<()> {
        if let Some(command) = self.commands.remove(&id) {
            command.cancellation.cancel();
        }
        self.publish_inventory()?;
        if let Some(reply) = reply {
            let _ = reply.send(());
        }
        Ok(())
    }

    fn publish_inventory(&mut self) -> io::Result<()> {
        let Some((_, source)) = self.proxy.as_mut() else {
            return Ok(());
        };
        replace_inventory(source, &self.commands, &mut self.backends)
    }

    /// Tell every connected command why the daemon is stopping.
    fn report_failure(&self, error: &io::Error) {
        for command in self.commands.values() {
            let _ = command.responses.try_send(Response::Error {
                message: error.to_string(),
            });
        }
    }

    /// Cancel every command, wait for its tasks, then release the proxy.
    async fn close(self) {
        for command in self.commands.values() {
            command.cancellation.cancel();
        }
        self.tasks.close();
        self.tasks.wait().await;
        drop(self.commands);
        drop(self.proxy);
    }
}

fn validate_services(
    commands: &BTreeMap<u64, RunningCommand>,
    services: &[ServiceConfig],
) -> io::Result<()> {
    let mut configured = BTreeMap::new();
    for command in commands.values() {
        for service in &command.services {
            configured.insert(
                (&service.label, &service.path),
                (&service.backend, &service.authorization),
            );
        }
    }
    let mut local = std::collections::BTreeSet::new();
    for service in services {
        service.validate()?;
        let key = (&service.label, &service.path);
        if !local.insert(key) {
            return Err(io::Error::other("duplicate service address in command"));
        }
        if configured
            .get(&key)
            .is_some_and(|old| *old != (&service.backend, &service.authorization))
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
    backends: &mut BTreeMap<Backend, BackendRef>,
) -> io::Result<()> {
    let mut instances = Vec::new();
    let mut used = std::collections::BTreeSet::new();
    for (id, command) in commands.iter().filter(|(_, command)| command.attached) {
        let services = command
            .services
            .iter()
            .map(|config| {
                used.insert(config.backend.clone());
                config.service(
                    backends
                        .entry(config.backend.clone())
                        .or_insert_with(|| config.backend.connector())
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
    backends.retain(|backend, _| used.contains(backend));
    Ok(())
}
fn report_ready(
    tasks: &TaskTracker,
    proxy: &Proxy,
    command: &RunningCommand,
    backends: &BTreeMap<Backend, BackendRef>,
) {
    let services = command
        .services
        .iter()
        .map(|config| config.service(backends[&config.backend].clone()))
        .collect::<io::Result<Vec<_>>>();
    let responses = command.responses.clone();
    let cancel = command.cancellation.clone();
    let proxy = proxy.clone();
    tasks.spawn(async move {
        let result = match services {
            Ok(services) => tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                result = proxy.wait_for_services(&services) => result.map_err(io::Error::other),
            },
            Err(error) => Err(error),
        };
        let response = match result {
            Ok(()) => Response::Ready,
            Err(error) => Response::Error {
                message: error.to_string(),
            },
        };
        let _ = responses.send(response).await;
    });
}

/// Serve one command's IPC connection, then tell the event loop it ended.
async fn serve_connection(
    stream: UnixStream,
    id: u64,
    events: mpsc::Sender<Event>,
    mut responses: mpsc::Receiver<Response>,
    cancellation: CancellationToken,
) {
    let (read, mut write) = stream.into_split();
    let mut read = ipc::reader(read);
    let result = exchange_messages(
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
async fn exchange_messages(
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
    let first_request = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        ipc::read::<Command>(read),
    );
    let first = tokio::select! {
        _ = cancellation.cancelled() => return Ok(()),
        first = first_request => first.map_err(io::Error::other)??,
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
            response = responses.recv() => match response {
                Some(response) => {
                    let failed = matches!(response, Response::Error { .. });
                    ipc::write(write, &response).await?;
                    if failed {
                        return Ok(());
                    }
                }
                None => return Err(io::Error::other("Devkit daemon stopped")),
            },
            _ = cancellation.cancelled() => return Err(io::Error::other("Devkit daemon stopped")),
            command = ipc::read::<Command>(read) => match command? {
                None => return Ok(()),
                Some(Command::Stop) => return stop_command(write, id, events).await,
                _ => return Err(io::Error::other("unexpected Devkit IPC request")),
            }
        }
    }
}

/// Detach the command, wait until the event loop has removed it, then confirm the stop.
async fn stop_command(
    write: &mut tokio::net::unix::OwnedWriteHalf,
    id: u64,
    events: &mpsc::Sender<Event>,
) -> io::Result<()> {
    let (reply, stopped) = oneshot::channel();
    events
        .send(Event::End {
            id,
            reply: Some(reply),
        })
        .await
        .map_err(io::Error::other)?;
    stopped.await.map_err(io::Error::other)?;
    ipc::write(write, &Response::Stopped).await?;
    Ok(())
}
