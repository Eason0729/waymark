//! Pause private traffic during reauthentication without collecting its body.
use crate::{
    Authorization, Inner,
    authentication::{AuthenticationCache, AuthenticationError, CachedAuthentication, GRACE},
};
use futures_util::future::BoxFuture;
use std::{
    io,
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
#[derive(Clone, Copy)]
struct State {
    version: u64,
    connection_id: u64,
    expires: Instant,
    closed: Option<AuthorizationError>,
}
pub(crate) struct StreamGate {
    cache: Arc<AuthenticationCache>,
    upload: waymark_http::Upload,
    state: Mutex<State>,
    changed: watch::Sender<u64>,
    closed: CancellationToken,
}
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
    fn set(&self, authentication: &CachedAuthentication) -> bool {
        self.cache.with_connection(|connection| {
            if !connection.connected || connection.version != authentication.version {
                return false;
            }
            let mut state = self.state.lock().expect("stream authorization");
            self.upload.set_authenticated(true);
            state.version = authentication.version;
            state.connection_id = authentication.connection_id;
            state.expires = state.expires.min(authentication.expires);
            self.changed.send_modify(|v| *v += 1);
            true
        })
    }
    fn anonymous(&self, expected: crate::authentication::Connection) -> bool {
        self.cache.with_connection(|connection| {
            if !connection.connected || connection.version != expected.version {
                return false;
            }
            let mut state = self.state.lock().expect("stream authorization");
            self.upload.set_authenticated(false);
            state.version = connection.version;
            state.connection_id = connection.id;
            self.changed.send_modify(|v| *v += 1);
            true
        })
    }
    fn close(&self, error: AuthorizationError) {
        self.state.lock().expect("stream authorization").closed = Some(error);
        self.closed.cancel();
        self.changed.send_modify(|v| *v += 1);
    }
    fn check(
        &self,
        connection: crate::authentication::Connection,
    ) -> Result<bool, AuthorizationError> {
        let state = self.state.lock().expect("stream authorization");
        if let Some(error) = state.closed {
            return Err(error);
        }
        if state.expires <= Instant::now() {
            return Err(AuthorizationError::Invalid);
        }
        Ok(connection.connected && connection.version == state.version)
    }
    pub fn failure(&self) -> Option<AuthorizationError> {
        self.cache.with_connection(|c| self.check(c)).err()
    }
    pub async fn wait(&self) -> Result<(), AuthorizationError> {
        let mut changed = self.changed.subscribe();
        let mut connection = self.cache.subscribe();
        loop {
            if self.cache.with_connection(|c| self.check(c))? {
                return Ok(());
            }
            tokio::select! {biased; _=self.closed.cancelled()=>(),_=changed.changed()=>(),_=connection.changed()=>()}
        }
    }
    pub async fn ended(&self) -> AuthorizationError {
        self.closed.cancelled().await;
        self.state
            .lock()
            .expect("stream authorization")
            .closed
            .unwrap_or(AuthorizationError::Unavailable)
    }
    pub fn poll<R>(
        self: &Arc<Self>,
        cx: &mut Context<'_>,
        waiting: &mut Option<BoxFuture<'static, Result<(), AuthorizationError>>>,
        run: impl FnOnce(&mut Context<'_>) -> Poll<R>,
    ) -> Poll<Result<R, AuthorizationError>> {
        // Keep a wakeup registered even if the socket/body itself is idle.
        loop {
            if waiting.is_none() {
                let mut stream = self.changed.subscribe();
                let mut cache = self.cache.subscribe();
                let closed = self.closed.clone();
                *waiting = Some(Box::pin(async move {
                    tokio::select! {_=closed.cancelled()=>(),_=stream.changed()=>(),_=cache.changed()=>()}
                    Ok(())
                }));
            }
            if waiting
                .as_mut()
                .expect("authorization wakeup")
                .as_mut()
                .poll(cx)
                .is_pending()
            {
                break;
            }
            *waiting = None;
            if let Err(error) = self.cache.with_connection(|c| self.check(c)) {
                return Poll::Ready(Err(error));
            }
        }
        self.cache
            .with_connection(|connection| match self.check(connection) {
                Ok(true) => run(cx).map(Ok),
                Ok(false) => Poll::Pending,
                Err(error) => Poll::Ready(Err(error)),
            })
    }
}
impl StreamAuthorization {
    pub fn start(
        service: waymark_interconnect::InterconnectClient,
        inner: &Arc<Inner>,
        rule: Authorization,
        address: String,
        token: Arc<str>,
        initial: CachedAuthentication,
        upload: waymark_http::Upload,
    ) -> Self {
        let (changed, _) = watch::channel(0);
        let gate = Arc::new(StreamGate {
            cache: inner.authentication.clone(),
            upload,
            state: Mutex::new(State {
                version: initial.version,
                connection_id: initial.connection_id,
                expires: initial.expires,
                closed: None,
            }),
            changed,
            closed: CancellationToken::new(),
        });
        let cancel = inner.closed.child_token();
        inner.tasks.spawn(gate.clone().monitor(
            service,
            inner.credential.access_token.clone(),
            rule,
            address,
            token,
            cancel.clone(),
        ));
        Self { gate, cancel }
    }
}
impl StreamGate {
    async fn monitor(
        self: Arc<Self>,
        service: waymark_interconnect::InterconnectClient,
        credential: String,
        rule: Authorization,
        address: String,
        token: Arc<str>,
        cancel: CancellationToken,
    ) {
        let mut changes = self.cache.subscribe();
        let mut resume_by: Option<Instant> = None;
        loop {
            changes.borrow_and_update();
            let state = *self.state.lock().expect("stream authorization");
            if Instant::now() >= state.expires {
                self.close(AuthorizationError::Invalid);
                return;
            }
            let connection = self.cache.connection();
            if !connection.connected || state.connection_id != connection.id {
                let deadline = self
                    .cache
                    .disconnected_at(state.connection_id)
                    .map(|at| at + GRACE)
                    .unwrap_or_else(Instant::now);
                resume_by = Some(resume_by.map_or(deadline, |previous| previous.min(deadline)));
            }
            if resume_by.is_some_and(|deadline| Instant::now() >= deadline) {
                self.close(AuthorizationError::Unavailable);
                return;
            }
            if !connection.connected {
                tokio::select! {
                    biased;
                    _=cancel.cancelled()=>{self.close(AuthorizationError::Unavailable);return;},
                    _=tokio::time::sleep_until(state.expires)=>{self.close(AuthorizationError::Invalid);return;},
                    _=tokio::time::sleep_until(resume_by.expect("disconnected deadline"))=>{self.close(AuthorizationError::Unavailable);return;},
                    _=changes.changed()=>continue,
                }
            }
            if state.version != connection.version {
                let authentication = tokio::select! {
                    biased;
                    _=cancel.cancelled()=>{self.close(AuthorizationError::Unavailable);return;},
                    _=tokio::time::sleep_until(state.expires)=>{self.close(AuthorizationError::Invalid);return;},
                    _=async {tokio::time::sleep_until(resume_by.expect("resume deadline")).await}, if resume_by.is_some()=>{self.close(AuthorizationError::Unavailable);return;},
                    result=self.cache.authenticate(&service,&credential,&token,&cancel)=>result,
                };
                match authentication {
                    Ok(authentication)
                        if rule.allows(Some(&authentication.authentication), &address) =>
                    {
                        if self.set(&authentication) {
                            resume_by = None;
                        }
                    }
                    Ok(_) => {
                        self.close(AuthorizationError::Denied);
                        return;
                    }
                    Err(AuthenticationError::Invalid) if rule == Authorization::OptionalUser => {
                        if self.anonymous(connection) {
                            resume_by = None;
                        }
                    }
                    Err(AuthenticationError::Invalid) => {
                        self.close(AuthorizationError::Invalid);
                        return;
                    }
                    Err(AuthenticationError::Unavailable)
                        if !self.cache.connection().connected
                            || self.cache.connection().id != connection.id =>
                    {
                        continue;
                    }
                    Err(AuthenticationError::Unavailable) => {
                        self.close(AuthorizationError::Unavailable);
                        return;
                    }
                }
                continue;
            }
            // Cache TTL bounds reuse by later requests. Existing streams follow change events and expiry.
            tokio::select! {
                biased;
                _=cancel.cancelled()=>{self.close(AuthorizationError::Unavailable);return;},
                _=tokio::time::sleep_until(state.expires)=>{self.close(AuthorizationError::Invalid);return;},
                _=changes.changed()=>(),
            }
        }
    }
}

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
impl<S: AsyncRead + Unpin> AsyncRead for AuthorizedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(gate) = &this.gate else {
            return Pin::new(&mut this.inner).poll_read(cx, out);
        };
        gate.poll(cx, &mut this.read, |cx| {
            Pin::new(&mut this.inner).poll_read(cx, out)
        })
        .map(|r| r.map_err(io::Error::other).and_then(|r| r))
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for AuthorizedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(gate) = &this.gate else {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        };
        gate.poll(cx, &mut this.write, |cx| {
            Pin::new(&mut this.inner).poll_write(cx, buf)
        })
        .map(|r| r.map_err(io::Error::other).and_then(|r| r))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(gate) = &this.gate else {
            return Pin::new(&mut this.inner).poll_flush(cx);
        };
        gate.poll(cx, &mut this.write, |cx| {
            Pin::new(&mut this.inner).poll_flush(cx)
        })
        .map(|r| r.map_err(io::Error::other).and_then(|r| r))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(gate) = &this.gate else {
            return Pin::new(&mut this.inner).poll_shutdown(cx);
        };
        gate.poll(cx, &mut this.write, |cx| {
            Pin::new(&mut this.inner).poll_shutdown(cx)
        })
        .map(|r| r.map_err(io::Error::other).and_then(|r| r))
    }
}
