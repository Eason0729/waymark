//! Pause private traffic during reauthentication without collecting its body.
use crate::{
    Authorization, Inner,
    authentication::{
        AuthenticationCache, AuthenticationError, CachedAuthentication, Connection, GRACE,
    },
};
use futures_util::future::BoxFuture;
use std::{
    io,
    ops::ControlFlow,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthorizationError {
    Invalid,
    Denied,
    Unavailable,
}
impl std::fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "Authentication expired or revoked",
            Self::Denied => "Access denied",
            Self::Unavailable => "Authentication unavailable",
        })
    }
}
impl std::error::Error for AuthorizationError {}

/// Authentication the stream is currently authorized under.
/// The stream is open while the cache connection still has this version.
#[derive(Clone, Copy)]
struct CurrentAuthorization {
    version: u64,
    connection_id: u64,
    expires: Instant,
    /// When the identity must be authenticated again; bounds how long a revocation goes unseen.
    reusable_until: Instant,
    closed: Option<AuthorizationError>,
}

/// Everything the monitor needs to reauthenticate the stream's token and reapply its rule.
pub(crate) struct Reauthentication {
    pub service: waymark_interconnect::InterconnectClient,
    pub access_token: String,
    pub rule: Authorization,
    pub label: String,
    pub token: Arc<str>,
}

/// Pauses streaming reads and writes until the stream is authorized for the current
/// connection version, and closes them when authorization ends.
pub(crate) struct StreamGate {
    cache: Arc<AuthenticationCache>,
    upload: waymark_http::Upload,
    current: Mutex<CurrentAuthorization>,
    changed: watch::Sender<u64>,
    closed: CancellationToken,
}

/// Owns the reauthentication monitor of one private stream; dropping it stops the monitor.
pub(crate) struct StreamAuthorization {
    pub gate: Arc<StreamGate>,
    cancel: CancellationToken,
}
impl Drop for StreamAuthorization {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl StreamGate {
    fn resume_authenticated(&self, authentication: &CachedAuthentication) -> bool {
        self.cache.with_connection(|connection| {
            if !connection.connected || connection.version != authentication.version {
                return false;
            }
            let mut current = self.current.lock().expect("stream authorization");
            self.upload.set_authenticated(true);
            current.version = authentication.version;
            current.connection_id = authentication.connection_id;
            current.expires = current.expires.min(authentication.expires);
            current.reusable_until = authentication.reusable_until;
            self.changed.send_modify(|v| *v += 1);
            true
        })
    }
    fn resume_anonymous(&self, expected: Connection) -> bool {
        self.cache.with_connection(|connection| {
            if !connection.connected || connection.version != expected.version {
                return false;
            }
            let mut current = self.current.lock().expect("stream authorization");
            self.upload.set_authenticated(false);
            current.version = connection.version;
            current.connection_id = connection.id;
            current.reusable_until = current.expires;
            self.changed.send_modify(|v| *v += 1);
            true
        })
    }
    fn close(&self, error: AuthorizationError) {
        self.current.lock().expect("stream authorization").closed = Some(error);
        self.closed.cancel();
        self.changed.send_modify(|v| *v += 1);
    }
    /// `Ok(false)` pauses the stream; `Err` ends it.
    fn is_open(&self, connection: Connection) -> Result<bool, AuthorizationError> {
        let current = self.current.lock().expect("stream authorization");
        if let Some(error) = current.closed {
            return Err(error);
        }
        if current.expires <= Instant::now() {
            return Err(AuthorizationError::Invalid);
        }
        Ok(connection.connected
            && connection.version == current.version
            && Instant::now() < current.reusable_until)
    }
    pub fn failure(&self) -> Option<AuthorizationError> {
        self.cache.with_connection(|c| self.is_open(c)).err()
    }
    pub async fn wait(&self) -> Result<(), AuthorizationError> {
        let mut changed = self.changed.subscribe();
        let mut connection = self.cache.subscribe();
        loop {
            if self.cache.with_connection(|c| self.is_open(c))? {
                return Ok(());
            }
            tokio::select! {
                biased;
                _ = self.closed.cancelled() => (),
                _ = changed.changed() => (),
                _ = connection.changed() => (),
            }
        }
    }
    pub async fn ended(&self) -> AuthorizationError {
        self.closed.cancelled().await;
        self.current
            .lock()
            .expect("stream authorization")
            .closed
            .unwrap_or(AuthorizationError::Unavailable)
    }
    /// Resolves on any change that may reopen or close the stream.
    fn change_notification(&self) -> BoxFuture<'static, Result<(), AuthorizationError>> {
        let mut stream = self.changed.subscribe();
        let mut cache = self.cache.subscribe();
        let closed = self.closed.clone();
        Box::pin(async move {
            tokio::select! {
                _ = closed.cancelled() => (),
                _ = stream.changed() => (),
                _ = cache.changed() => (),
            }
            Ok(())
        })
    }
    /// Polls `run` only while the stream is open.
    pub fn poll_when_open<R>(
        self: &Arc<Self>,
        cx: &mut Context<'_>,
        waiting: &mut Option<BoxFuture<'static, Result<(), AuthorizationError>>>,
        run: impl FnOnce(&mut Context<'_>) -> Poll<R>,
    ) -> Poll<Result<R, AuthorizationError>> {
        // Keep a wakeup registered even if the socket/body itself is idle.
        loop {
            let wakeup = waiting.get_or_insert_with(|| self.change_notification());
            if wakeup.as_mut().poll(cx).is_pending() {
                break;
            }
            *waiting = None;
            if let Err(error) = self.cache.with_connection(|c| self.is_open(c)) {
                return Poll::Ready(Err(error));
            }
        }
        self.cache
            .with_connection(|connection| match self.is_open(connection) {
                Ok(true) => run(cx).map(Ok),
                Ok(false) => Poll::Pending,
                Err(error) => Poll::Ready(Err(error)),
            })
    }
}

impl StreamAuthorization {
    pub fn start(
        inner: &Arc<Inner>,
        reauthentication: Reauthentication,
        initial: CachedAuthentication,
        upload: waymark_http::Upload,
    ) -> Self {
        let (changed, _) = watch::channel(0);
        let gate = Arc::new(StreamGate {
            cache: inner.authentication.clone(),
            upload,
            current: Mutex::new(CurrentAuthorization {
                version: initial.version,
                connection_id: initial.connection_id,
                expires: initial.expires,
                reusable_until: initial.reusable_until,
                closed: None,
            }),
            changed,
            closed: CancellationToken::new(),
        });
        let cancel = inner.closed.child_token();
        inner
            .tasks
            .spawn(gate.clone().monitor(reauthentication, cancel.clone()));
        Self { gate, cancel }
    }
}

/// Reauthentication monitor: each step either keeps the stream or closes it with an error.
impl StreamGate {
    async fn monitor(
        self: Arc<Self>,
        reauthentication: Reauthentication,
        cancel: CancellationToken,
    ) {
        let mut changes = self.cache.subscribe();
        let mut resume_by: Option<Instant> = None;
        loop {
            changes.borrow_and_update();
            let step = self
                .monitor_step(&reauthentication, &cancel, &mut changes, &mut resume_by)
                .await;
            if let ControlFlow::Break(error) = step {
                self.close(error);
                return;
            }
        }
    }

    async fn monitor_step(
        &self,
        reauthentication: &Reauthentication,
        cancel: &CancellationToken,
        changes: &mut watch::Receiver<u64>,
        resume_by: &mut Option<Instant>,
    ) -> ControlFlow<AuthorizationError> {
        let current = *self.current.lock().expect("stream authorization");
        if Instant::now() >= current.expires {
            return ControlFlow::Break(AuthorizationError::Invalid);
        }
        let connection = self.cache.connection();
        if !connection.connected || current.connection_id != connection.id {
            let deadline = self
                .cache
                .disconnected_at(current.connection_id)
                .map(|at| at + GRACE)
                .unwrap_or_else(Instant::now);
            *resume_by = Some(resume_by.map_or(deadline, |previous| previous.min(deadline)));
        }
        if resume_by.is_some_and(|deadline| Instant::now() >= deadline) {
            return ControlFlow::Break(AuthorizationError::Unavailable);
        }
        if !connection.connected {
            let deadline = resume_by.expect("disconnected deadline");
            return wait_for_reconnect(cancel, current.expires, deadline, changes).await;
        }
        if current.version != connection.version || Instant::now() >= current.reusable_until {
            return self
                .reauthenticate(
                    reauthentication,
                    connection,
                    current.expires,
                    resume_by,
                    cancel,
                )
                .await;
        }
        // The stream authenticates again when its cached identity is no longer reusable.
        tokio::select! {
            biased;
            _ = cancel.cancelled() => ControlFlow::Break(AuthorizationError::Unavailable),
            _ = tokio::time::sleep_until(current.expires) => {
                ControlFlow::Break(AuthorizationError::Invalid)
            }
            _ = tokio::time::sleep_until(current.reusable_until) => ControlFlow::Continue(()),
            _ = changes.changed() => ControlFlow::Continue(()),
        }
    }

    async fn reauthenticate(
        &self,
        reauthentication: &Reauthentication,
        connection: Connection,
        expires: Instant,
        resume_by: &mut Option<Instant>,
        cancel: &CancellationToken,
    ) -> ControlFlow<AuthorizationError> {
        let deadline = *resume_by;
        let Reauthentication {
            service,
            access_token,
            token,
            ..
        } = reauthentication;
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return ControlFlow::Break(AuthorizationError::Unavailable),
            _ = tokio::time::sleep_until(expires) => {
                return ControlFlow::Break(AuthorizationError::Invalid);
            }
            _ = async { tokio::time::sleep_until(deadline.expect("resume deadline")).await },
                if deadline.is_some() =>
            {
                return ControlFlow::Break(AuthorizationError::Unavailable);
            }
            result = self.cache.authenticate(service, access_token, token, cancel) => result,
        };
        let resumed = match result {
            Ok(authentication) if reauthentication.allows(&authentication) => {
                self.resume_authenticated(&authentication)
            }
            Ok(_) => return ControlFlow::Break(AuthorizationError::Denied),
            Err(AuthenticationError::Invalid)
                if reauthentication.rule == Authorization::OptionalUser =>
            {
                self.resume_anonymous(connection)
            }
            Err(AuthenticationError::Invalid) => {
                return ControlFlow::Break(AuthorizationError::Invalid);
            }
            Err(AuthenticationError::Unavailable) if self.connection_changed(connection) => false,
            Err(AuthenticationError::Unavailable) => {
                return ControlFlow::Break(AuthorizationError::Unavailable);
            }
        };
        if resumed {
            *resume_by = None;
        }
        ControlFlow::Continue(())
    }

    fn connection_changed(&self, connection: Connection) -> bool {
        let now = self.cache.connection();
        !now.connected || now.id != connection.id
    }
}

impl Reauthentication {
    fn allows(&self, authentication: &CachedAuthentication) -> bool {
        self.rule
            .allows(Some(&authentication.authentication), &self.label)
    }
}

async fn wait_for_reconnect(
    cancel: &CancellationToken,
    expires: Instant,
    resume_by: Instant,
    changes: &mut watch::Receiver<u64>,
) -> ControlFlow<AuthorizationError> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => ControlFlow::Break(AuthorizationError::Unavailable),
        _ = tokio::time::sleep_until(expires) => ControlFlow::Break(AuthorizationError::Invalid),
        _ = tokio::time::sleep_until(resume_by) => {
            ControlFlow::Break(AuthorizationError::Unavailable)
        }
        _ = changes.changed() => ControlFlow::Continue(()),
    }
}

/// Byte stream whose reads and writes wait for, or end with, its stream authorization.
pub(crate) struct AuthorizedIo<S> {
    inner: S,
    gate: Option<Arc<StreamGate>>,
    read: Option<BoxFuture<'static, Result<(), AuthorizationError>>>,
    write: Option<BoxFuture<'static, Result<(), AuthorizationError>>>,
}
impl<S> AuthorizedIo<S> {
    pub fn new(inner: S, gate: Option<Arc<StreamGate>>) -> Self {
        Self {
            inner,
            gate,
            read: None,
            write: None,
        }
    }
}

fn poll_authorized_io<R>(
    gate: Option<&Arc<StreamGate>>,
    waiting: &mut Option<BoxFuture<'static, Result<(), AuthorizationError>>>,
    cx: &mut Context<'_>,
    run: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<R>>,
) -> Poll<io::Result<R>> {
    let Some(gate) = gate else {
        return run(cx);
    };
    gate.poll_when_open(cx, waiting, run)
        .map(|r| r.map_err(io::Error::other).and_then(|r| r))
}

impl<S: AsyncRead + Unpin> AsyncRead for AuthorizedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_authorized_io(this.gate.as_ref(), &mut this.read, cx, |cx| {
            Pin::new(&mut this.inner).poll_read(cx, out)
        })
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for AuthorizedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_authorized_io(this.gate.as_ref(), &mut this.write, cx, |cx| {
            Pin::new(&mut this.inner).poll_write(cx, buf)
        })
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_authorized_io(this.gate.as_ref(), &mut this.write, cx, |cx| {
            Pin::new(&mut this.inner).poll_flush(cx)
        })
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_authorized_io(this.gate.as_ref(), &mut this.write, cx, |cx| {
            Pin::new(&mut this.inner).poll_shutdown(cx)
        })
    }
}
