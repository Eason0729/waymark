use crate::protocol::OperationError;
use std::{fmt, pin::Pin};

use futures_util::Stream;
use tokio_util::sync::CancellationToken;

/// Owned message stream used by Core session handling.
/// Each item contains a protocol message or an invocation failure.
pub type MessageStream<T> = Pin<Box<dyn Stream<Item = Result<T, OperationError>> + Send>>;

/// Local authentication and cancellation of an Interconnect call.
/// WebSocket requests carry Core’s authenticated connection context in local extensions.
/// Direct calls present access tokens for authentication when handling each operation.
#[derive(Clone)]
pub struct CallContext {
    pub access_token: Option<String>,
    pub(crate) connection_installation_id: Option<String>,
    pub cancellation: CancellationToken,
}

impl CallContext {
    pub fn from_request<T>(request: &tonic::Request<T>) -> Result<CallContext, tonic::Status> {
        if let Some(context) = request.extensions().get::<CallContext>() {
            return Ok(context.clone());
        }
        Ok(CallContext::anonymous())
    }

    /// Local call metadata. The network server supplies its own context after upgrading.
    pub fn request<T>(&self, input: T) -> Result<tonic::Request<T>, OperationError> {
        let mut request = tonic::Request::new(input);
        request.extensions_mut().insert(self.clone());
        Ok(request)
    }

    /// Attach a presented RPC access token. The service authenticates it when handling the call.
    pub fn with_access_token(access_token: impl Into<String>) -> Self {
        Self {
            access_token: Some(access_token.into()),
            connection_installation_id: None,
            cancellation: CancellationToken::new(),
        }
    }

    pub fn anonymous() -> Self {
        Self {
            access_token: None,
            connection_installation_id: None,
            cancellation: CancellationToken::new(),
        }
    }
}

impl fmt::Debug for CallContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallContext")
            .field("access_token_present", &self.access_token.is_some())
            .field("cancelled", &self.cancellation.is_cancelled())
            .finish()
    }
}

/// An Interconnect connection whose access token Core accepted.
pub struct AuthenticatedConnection {
    pub installation_id: String,
    /// Attached to every call on the connection; it owns the connection's lifetime.
    pub context: CallContext,
    pub expires_at: Option<i64>,
}

/// Authentication and lifetime of the outer HTTP WebSocket connection.
#[async_trait::async_trait]
pub trait InstallationAuthentication: Send + Sync + 'static {
    async fn authenticate_connection(&self, access_token: &str) -> Result<String, OperationError>;
    async fn open_connection(
        &self,
        access_token: &str,
    ) -> Result<AuthenticatedConnection, OperationError>;
    async fn end_connection(&self, connection: &AuthenticatedConnection);
    fn now(&self) -> i64;
}

/// The secrets Core proves it holds to each installation.
pub trait CoreAuthentication: Send + Sync + 'static {
    fn installation_secret(&self, installation_id: &str) -> Result<String, OperationError>;
}
