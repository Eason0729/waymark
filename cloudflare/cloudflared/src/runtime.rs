use std::{ffi::CString, sync::mpsc};

use cloudflared_sys as sys;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Credentials and ingress service value passed to one embedded tunnel connector.
/// Debug output omits the connector token.
pub struct ConnectorConfig {
    pub token: String,
    /// Local cloudflared ingress `service`: an HTTP(S) URL or
    /// `unix:/absolute/socket/path`, retained across remote tunnel updates.
    pub service: String,
}

impl std::fmt::Debug for ConnectorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectorConfig")
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

/// Tunnel connector connection and termination observations.
/// `Connected` reports the number of established provider connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectorEvent {
    Connecting,
    Connected { connections: u32 },
    Disconnected,
    Stopped,
    Failed,
}

/// Configuration, native execution and completion failures of the owned tunnel connector.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConnectorError {
    #[error("connector configuration contains a NUL byte")]
    InvalidString,
    #[error("the connector requires a Tokio runtime")]
    NoRuntime,
    #[error("cannot start connector completion thread: {0}")]
    Worker(String),
    #[error("embedded connector returned status {0}")]
    Native(i32),
    #[error("embedded connector failed during {0:?}")]
    Failed(ConnectorFailureStage),
    #[error("connector completion channel closed unexpectedly")]
    CompletionLost,
}

/// Stage at which the connector failed; underlying errors may contain credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectorFailureStage {
    Features,
    ClientConfiguration,
    Ingress,
    Orchestrator,
    Protocol,
    Tls,
    Tunnel,
    Unknown,
}

fn failure_stage(stage: u32) -> ConnectorFailureStage {
    match stage {
        sys::WM_FAILURE_FEATURES => ConnectorFailureStage::Features,
        sys::WM_FAILURE_CLIENT_CONFIG => ConnectorFailureStage::ClientConfiguration,
        sys::WM_FAILURE_INGRESS => ConnectorFailureStage::Ingress,
        sys::WM_FAILURE_ORCHESTRATOR => ConnectorFailureStage::Orchestrator,
        sys::WM_FAILURE_PROTOCOL => ConnectorFailureStage::Protocol,
        sys::WM_FAILURE_TLS => ConnectorFailureStage::Tls,
        sys::WM_FAILURE_TUNNEL => ConnectorFailureStage::Tunnel,
        _ => ConnectorFailureStage::Unknown,
    }
}

/// Own a connector until native completion. Dropping requests cancellation;
/// `shutdown` additionally waits until Go can no longer invoke Rust callbacks.
pub struct Connector {
    cancel: CancellationToken,
    events: watch::Receiver<ConnectorEvent>,
    tls_fallback: watch::Receiver<Option<(u16, u16)>>,
    completion: watch::Receiver<Option<Result<(), ConnectorError>>>,
}

/// Requests native cancellation when the Tokio cancellation task ends or is dropped.
/// The independent completion thread retains callback storage until native wait finishes.
struct StopOnDrop(u64);
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        // SAFETY: Handles are opaque integer IDs. Stop is concurrent/idempotent;
        // an already released ID returns WM_UNKNOWN_HANDLE and is never reused.
        unsafe { sys::wm_tunnel_stop(self.0) };
    }
}

struct CallbackState {
    events: watch::Sender<ConnectorEvent>,
    tls_fallback: watch::Sender<Option<(u16, u16)>>,
}

struct CallbackSender(*mut CallbackState);

// SAFETY: `CallbackState` contains only `watch::Sender`s which are `Send + Sync`, and
// ownership of the allocation moves exclusively to the completion thread which drops it
// only after `wm_tunnel_wait` guarantees no further callbacks can run.
unsafe impl Send for CallbackSender {}

impl Drop for CallbackSender {
    fn drop(&mut self) {
        // SAFETY: Allocated with `Box::into_raw` in `Connector::start` and dropped once.
        unsafe { drop(Box::from_raw(self.0)) };
    }
}

unsafe extern "C" fn status(context: usize, native: u32, detail: u32) {
    // The callback runs only library code. Abort on an unexpected panic rather
    // than unwinding through C/Go or silently losing the connector's state.
    if std::panic::catch_unwind(|| {
        // SAFETY: The completion thread owns this allocation, created with `Box::into_raw`
        // before start and dropped only after `wm_tunnel_wait` reports callback quiescence.
        let state = unsafe { &*(context as *const CallbackState) };
        if native == sys::WM_TLS_FALLBACK {
            let version = (detail >> 16) as u16;
            let curve_id = (detail & 0xffff) as u16;
            state.tls_fallback.send_replace(Some((version, curve_id)));
            return;
        }
        let event = match native {
            sys::WM_CONNECTING => ConnectorEvent::Connecting,
            sys::WM_CONNECTED => ConnectorEvent::Connected {
                connections: detail,
            },
            sys::WM_DISCONNECTED => ConnectorEvent::Disconnected,
            sys::WM_STOPPED => ConnectorEvent::Stopped,
            _ => ConnectorEvent::Failed,
        };
        state.events.send_replace(event);
    })
    .is_err()
    {
        std::process::abort();
    }
}

unsafe extern "C" fn log_message(
    _context: usize,
    level: u32,
    message: *const std::ffi::c_char,
    len: usize,
) {
    if std::panic::catch_unwind(|| {
        if message.is_null() || len == 0 {
            return;
        }
        // SAFETY: Go allocates a temporary C buffer of `len` bytes valid for the callback duration.
        let bytes = unsafe { std::slice::from_raw_parts(message.cast::<u8>(), len) };
        let text = String::from_utf8_lossy(bytes);
        match level {
            sys::WM_LOG_ERROR => tracing::error!(target: "cloudflared::connector", "{text}"),
            sys::WM_LOG_WARN => tracing::warn!(target: "cloudflared::connector", "{text}"),
            sys::WM_LOG_INFO => tracing::info!(target: "cloudflared::connector", "{text}"),
            _ => (),
        }
    })
    .is_err()
    {
        std::process::abort();
    }
}

/// Cap embedded `cloudflared` logs at `info`: upstream `debug` dumps raw HTTP headers including cookies.
fn connector_log_level() -> u32 {
    if tracing::enabled!(target: "cloudflared::connector", tracing::Level::INFO) {
        sys::WM_LOG_INFO
    } else if tracing::enabled!(target: "cloudflared::connector", tracing::Level::WARN) {
        sys::WM_LOG_WARN
    } else if tracing::enabled!(target: "cloudflared::connector", tracing::Level::ERROR) {
        sys::WM_LOG_ERROR
    } else {
        sys::WM_LOG_OFF
    }
}

fn native_result(code: i32) -> Result<(), ConnectorError> {
    if code == sys::WM_OK as i32 {
        Ok(())
    } else {
        Err(ConnectorError::Native(code))
    }
}

impl Connector {
    /// Start the embedded tunnel connector. Success means configuration was accepted;
    /// subscribe to events to observe an established tunnel connection.
    pub fn start(
        config: ConnectorConfig,
        cancellation: &CancellationToken,
    ) -> Result<Self, ConnectorError> {
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| ConnectorError::NoRuntime)?;
        let token = CString::new(config.token).map_err(|_| ConnectorError::InvalidString)?;
        let service = CString::new(config.service).map_err(|_| ConnectorError::InvalidString)?;
        let (event_sender, events) = watch::channel(ConnectorEvent::Connecting);
        let (tls_fallback_sender, tls_fallback) = watch::channel(None);
        let callback_ptr = Box::into_raw(Box::new(CallbackState {
            events: event_sender,
            tls_fallback: tls_fallback_sender,
        }));
        let context = callback_ptr as usize;
        let callback_data = CallbackSender(callback_ptr);
        let (completion_sender, completion) = watch::channel(None);
        let (handle_sender, handle_receiver) = mpsc::sync_channel::<Option<u64>>(1);
        // Allocate the native waiter before starting Go. It remains independent
        // of Tokio task cancellation and retains callback storage through wait.
        std::thread::Builder::new()
            .name("cloudflared-completion".into())
            .spawn(move || {
                let Ok(Some(handle)) = handle_receiver.recv() else {
                    return;
                };
                // SAFETY: Start issued this handle; this thread is its only releaser.
                let status = unsafe { sys::wm_tunnel_wait(handle) };
                let outcome = if status == sys::WM_CONNECTOR_FAILED as i32 {
                    // SAFETY: Wait finished and this thread owns the unreleased handle.
                    Err(ConnectorError::Failed(failure_stage(unsafe {
                        sys::wm_tunnel_failure_stage(handle)
                    })))
                } else {
                    native_result(status)
                };
                // SAFETY: Wait has completed, so release cannot free a running connector.
                let released = native_result(unsafe { sys::wm_tunnel_release(handle) });
                completion_sender.send_replace(Some(outcome.and(released)));
                drop(callback_data);
            })
            .map_err(|e| ConnectorError::Worker(e.to_string()))?;
        let mut handle = 0;
        let max_log_level = connector_log_level();
        // SAFETY: Both strings remain allocated during start, which copies them.
        // The Go implementation does not modify these input buffers. Callback data
        // is owned by the already running completion thread until wait returns.
        let started = unsafe {
            sys::wm_tunnel_start(
                token.as_ptr().cast_mut(),
                service.as_ptr().cast_mut(),
                Some(status),
                Some(log_message),
                max_log_level,
                context,
                &mut handle,
            )
        };
        if let Err(error) = native_result(started) {
            let _ = handle_sender.send(None);
            return Err(error);
        }
        handle_sender
            .send(Some(handle))
            .expect("completion thread waits for its handle");
        let cancel = cancellation.child_token();
        let stop = StopOnDrop(handle);
        let stop_requested = cancel.clone();
        let mut done = completion.clone();
        runtime.spawn(async move {
            let _stop = stop;
            tokio::select! {
                _ = stop_requested.cancelled() => (),
                _ = done.wait_for(Option::is_some) => (),
            }
        });
        Ok(Self {
            cancel,
            events,
            tls_fallback,
            completion,
        })
    }

    /// Observe the latest connector state. Intermediate states can be combined.
    pub fn subscribe(&self) -> watch::Receiver<ConnectorEvent> {
        self.events.clone()
    }

    pub async fn wait(&mut self) -> Result<(), ConnectorError> {
        self.completion
            .wait_for(Option::is_some)
            .await
            .map_err(|_| ConnectorError::CompletionLost)?
            .as_ref()
            .expect("completed result")
            .clone()
    }

    pub async fn shutdown(mut self) -> Result<(), ConnectorError> {
        self.cancel.cancel();
        self.wait().await
    }

    /// Log connection changes until the connector completes, or shut it down when `stop` fires.
    pub async fn run(mut self, stop: &CancellationToken) -> Result<(), ConnectorError> {
        let mut events = self.subscribe();
        let mut tls_fallback = self.tls_fallback.clone();
        let mut events_open = true;
        let mut tls_fallback_open = true;
        loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => return self.shutdown().await,
                result = self.wait() => {
                    if let Err(error) = &result {
                        tracing::error!(%error, "Cloudflare tunnel connector failed");
                    }
                    return result;
                }
                changed = tls_fallback.changed(), if tls_fallback_open => {
                    if changed.is_err() {
                        tls_fallback_open = false;
                        continue;
                    }
                    if let Some((version, curve_id)) = *tls_fallback.borrow_and_update() {
                        tracing::warn!(
                            tls_version = %tls_version_label(version),
                            curve = %curve_label(curve_id),
                            "Cloudflare tunnel fell back to classical TLS key exchange"
                        );
                    }
                }
                changed = events.changed(), if events_open => {
                    if changed.is_err() {
                        events_open = false;
                        continue;
                    }
                    match *events.borrow_and_update() {
                        ConnectorEvent::Connected { connections } => {
                            tracing::info!(connections, "Cloudflare tunnel connected");
                        }
                        ConnectorEvent::Disconnected => {
                            tracing::warn!("Cloudflare tunnel disconnected; reconnecting");
                        }
                        _ => (),
                    }
                }
            }
        }
    }
}

fn tls_version_label(version: u16) -> String {
    match version {
        0x0303 => "TLSv1.2".into(),
        0x0304 => "TLSv1.3".into(),
        other => format!("0x{other:04x}"),
    }
}

fn curve_label(curve_id: u16) -> String {
    match curve_id {
        0x0017 => "CurveP256".into(),
        0x0018 => "CurveP384".into(),
        0x0019 => "CurveP521".into(),
        0x001d => "X25519".into(),
        other => format!("0x{other:04x}"),
    }
}

impl Drop for Connector {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_lifecycle_rejects_an_unknown_handle() {
        // SAFETY: Each function checks the numeric handle before accessing connector state.
        let statuses = unsafe {
            [
                sys::wm_tunnel_stop(0),
                sys::wm_tunnel_wait(0),
                sys::wm_tunnel_release(0),
            ]
        };
        assert_eq!(statuses, [sys::WM_UNKNOWN_HANDLE as i32; 3]);
    }

    #[tokio::test]
    async fn malformed_credentials_fail_before_network_start() {
        let result = Connector::start(
            ConnectorConfig {
                token: "invalid".into(),
                service: "http://127.0.0.1:8080".into(),
            },
            &CancellationToken::new(),
        );
        assert!(
            matches!(result, Err(ConnectorError::Native(code)) if code == sys::WM_INVALID_ARGUMENT as i32)
        );
    }

    #[test]
    fn debug_output_does_not_contain_the_connector_token() {
        let config = ConnectorConfig {
            token: "secret-token".into(),
            service: "unix:/tmp/proxy.sock".into(),
        };
        assert!(!format!("{config:?}").contains("secret-token"));
    }

    #[test]
    fn native_failure_stages_are_reported_without_provider_details() {
        assert_eq!(
            failure_stage(sys::WM_FAILURE_TLS),
            ConnectorFailureStage::Tls
        );
        assert_eq!(
            failure_stage(sys::WM_FAILURE_TUNNEL),
            ConnectorFailureStage::Tunnel
        );
        assert_eq!(failure_stage(u32::MAX), ConnectorFailureStage::Unknown);
    }
}
