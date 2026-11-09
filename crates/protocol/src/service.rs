use crate::{ErrorCode, OperationError};
use std::{fmt, pin::Pin};

use futures_util::Stream;
use tokio_util::sync::CancellationToken;

/// Owned message stream used by Core session handling.
/// Each item contains a protocol message or an invocation failure.
pub type MessageStream<T> = Pin<Box<dyn Stream<Item = Result<T, OperationError>> + Send>>;

/// Presented RPC credential and cancellation shared by direct and remote calls.
/// WebSocket requests carry Core’s authenticated connection context in local extensions.
/// Direct calls present credentials for authentication when handling each operation.
#[derive(Clone)]
pub struct CallContext {
    pub credential: Option<String>,
    pub cancellation: CancellationToken,
}

impl CallContext {
    pub fn from_request<T>(request: &tonic::Request<T>) -> Result<CallContext, tonic::Status> {
        if let Some(context) = request.extensions().get::<CallContext>() {
            return Ok(context.clone());
        }
        let credential = request
            .metadata()
            .get("authorization")
            .map(|value| {
                let value = value
                    .to_str()
                    .map_err(|_| tonic::Status::unauthenticated("credential_invalid"))?;
                value
                    .strip_prefix("Waymark ")
                    .filter(|secret| !secret.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| tonic::Status::unauthenticated("credential_invalid"))
            })
            .transpose()?;
        Ok(CallContext {
            credential,
            cancellation: Default::default(),
        })
    }

    pub fn request<T>(&self, input: T) -> Result<tonic::Request<T>, OperationError> {
        let mut request = tonic::Request::new(input);
        if let Some(credential) = &self.credential {
            request.metadata_mut().insert(
                "authorization",
                format!("Waymark {credential}").parse().map_err(|_| {
                    OperationError::new(ErrorCode::Unauthenticated, "credential_invalid")
                })?,
            );
        }
        request.extensions_mut().insert(self.clone());
        Ok(request)
    }

    /// Attach a presented RPC credential. The service authenticates it when handling the call.
    pub fn with_credential(credential: impl Into<String>) -> Self {
        Self {
            credential: Some(credential.into()),
            cancellation: CancellationToken::new(),
        }
    }

    pub fn anonymous() -> Self {
        Self {
            credential: None,
            cancellation: CancellationToken::new(),
        }
    }
}

impl fmt::Debug for CallContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallContext")
            .field("credential_present", &self.credential.is_some())
            .field("cancelled", &self.cancellation.is_cancelled())
            .finish()
    }
}

/// Authentication and lifetime of the outer HTTP WebSocket connection.
#[async_trait::async_trait]
pub trait ClientAuthentication: Send + Sync + 'static {
    async fn authenticate_connection(
        &self,
        context: CallContext,
    ) -> Result<CallContext, OperationError>;
}
