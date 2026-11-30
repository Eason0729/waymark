//! gRPC over WebSocket transport for the protocol generated in `crate::protocol`: the client, and
//! the WebSocket framing Core's server shares. In-process callers use the same generated client
//! and server without opening a socket.
mod client;
pub mod core_authentication;
pub mod installation;
pub mod websocket;
use crate::protocol::OperationError;
pub(crate) use client::client;
#[cfg(test)]
pub(crate) use client::connect_socket;
pub use client::{Connection, Connector, RpcClient, connect_websocket, in_process};
use tokio_util::sync::CancellationToken;

/// Delay before repeating a call that failed with a transient error.
pub const RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

/// Repeat `attempt` every [`RETRY_DELAY`] while it fails with a transient error.
/// Returns `None` once `cancel` fires.
pub async fn retry_transient<T, F>(
    cancel: &CancellationToken,
    operation: &str,
    mut attempt: impl FnMut() -> F,
) -> Option<Result<T, OperationError>>
where
    F: Future<Output = Result<T, OperationError>>,
{
    loop {
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            result = attempt() => result,
        };
        match result {
            Err(error) if error.is_transient() => {
                tracing::warn!(operation, %error, "Transient failure; retrying in 1s");
            }
            result => return Some(result),
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            _ = tokio::time::sleep(RETRY_DELAY) => (),
        }
    }
}

/// Whether a URL host names this machine, where Core may be reached without TLS.
fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ErrorCode;

    #[tokio::test(start_paused = true)]
    async fn transient_failures_are_retried_and_permanent_ones_returned() {
        let cancel = CancellationToken::new();
        let mut calls = 0;
        let result = retry_transient(&cancel, "test", || {
            calls += 1;
            let codes = [ErrorCode::Unavailable, ErrorCode::Unauthenticated];
            let code = codes[usize::from(calls >= 3)];
            std::future::ready(Err::<(), _>(OperationError::new(code, "failed")))
        })
        .await;
        assert_eq!(calls, 3);
        assert_eq!(
            result.unwrap().unwrap_err().code,
            ErrorCode::Unauthenticated
        );
        cancel.cancel();
        let result = retry_transient(&cancel, "test", || std::future::ready(Ok(())));
        assert!(result.await.is_none());
    }
}
