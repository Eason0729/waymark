use crate::{ErrorCode, OperationError};
use std::{fmt, pin::Pin};

use futures_util::Stream;
use tokio_util::sync::CancellationToken;

/// Owned message stream used by Core session handling.
/// Each item contains a protocol message or an invocation failure.
pub type MessageStream<T> = Pin<Box<dyn Stream<Item = Result<T, OperationError>> + Send>>;

/// Presented RPC access token and cancellation shared by direct and remote calls.
/// WebSocket requests carry Core’s authenticated connection context in local extensions.
/// Direct calls present access tokens for authentication when handling each operation.
#[derive(Clone)]
pub struct CallContext {
    pub access_token: Option<String>,
    pub cancellation: CancellationToken,
}

impl CallContext {
    pub fn from_request<T>(request: &tonic::Request<T>) -> Result<CallContext, tonic::Status> {
        if let Some(context) = request.extensions().get::<CallContext>() {
            return Ok(context.clone());
        }
        let access_token = request
            .metadata()
            .get("authorization")
            .map(|value| {
                let value = value
                    .to_str()
                    .map_err(|_| tonic::Status::unauthenticated("access_token_invalid"))?;
                value
                    .strip_prefix("Waymark ")
                    .filter(|secret| !secret.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| tonic::Status::unauthenticated("access_token_invalid"))
            })
            .transpose()?;
        Ok(CallContext {
            access_token,
            cancellation: Default::default(),
        })
    }

    pub fn request<T>(&self, input: T) -> Result<tonic::Request<T>, OperationError> {
        let mut request = tonic::Request::new(input);
        if let Some(access_token) = &self.access_token {
            request.metadata_mut().insert(
                "authorization",
                format!("Waymark {access_token}").parse().map_err(|_| {
                    OperationError::new(ErrorCode::Unauthenticated, "access_token_invalid")
                })?,
            );
        }
        request.extensions_mut().insert(self.clone());
        Ok(request)
    }

    /// Attach a presented RPC access token. The service authenticates it when handling the call.
    pub fn with_access_token(access_token: impl Into<String>) -> Self {
        Self {
            access_token: Some(access_token.into()),
            cancellation: CancellationToken::new(),
        }
    }

    pub fn anonymous() -> Self {
        Self {
            access_token: None,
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
    pub client_id: String,
    /// Attached to every call on the connection; it owns the connection's lifetime.
    pub context: CallContext,
}

/// Authentication and lifetime of the outer HTTP WebSocket connection.
#[async_trait::async_trait]
pub trait ClientAuthentication: Send + Sync + 'static {
    async fn authenticate_connection(
        &self,
        context: CallContext,
    ) -> Result<AuthenticatedConnection, OperationError>;
}

/// The secrets Core proves it holds to each installation.
pub trait CoreAuthentication: Send + Sync + 'static {
    fn installation_secret(&self, client_id: &str) -> Result<String, OperationError>;
}
