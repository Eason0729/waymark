//! Operation errors shared by service implementations and callers.
/// Application failure classification converted to a gRPC status at the service boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidArgument,
    Unauthenticated,
    PermissionDenied,
    NotFound,
    FailedPrecondition,
    AlreadyExists,
    Aborted,
    ResourceExhausted,
    Unavailable,
    Internal,
    Unimplemented,
}

/// Application failure used by Core and the proxy.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
#[error("{code:?}: {reason}")]
pub struct OperationError {
    pub code: ErrorCode,
    pub reason: String,
}

impl OperationError {
    pub fn new(code: ErrorCode, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }

    /// Whether the same call may succeed later. Every other failure is permanent: retrying it
    /// repeats the same refusal.
    pub fn is_transient(&self) -> bool {
        matches!(
            self.code,
            ErrorCode::Unavailable | ErrorCode::ResourceExhausted
        )
    }
}

impl From<OperationError> for tonic::Status {
    fn from(error: OperationError) -> Self {
        use tonic::Code;
        let code = match error.code {
            ErrorCode::InvalidArgument => Code::InvalidArgument,
            ErrorCode::Unauthenticated => Code::Unauthenticated,
            ErrorCode::PermissionDenied => Code::PermissionDenied,
            ErrorCode::NotFound => Code::NotFound,
            ErrorCode::FailedPrecondition => Code::FailedPrecondition,
            ErrorCode::AlreadyExists => Code::AlreadyExists,
            ErrorCode::Aborted => Code::Aborted,
            ErrorCode::ResourceExhausted => Code::ResourceExhausted,
            ErrorCode::Unavailable => Code::Unavailable,
            ErrorCode::Internal => Code::Internal,
            ErrorCode::Unimplemented => Code::Unimplemented,
        };
        tonic::Status::new(code, error.reason)
    }
}

impl From<tonic::Status> for OperationError {
    fn from(error: tonic::Status) -> Self {
        use tonic::Code;
        let code = match error.code() {
            Code::InvalidArgument => ErrorCode::InvalidArgument,
            Code::Unauthenticated => ErrorCode::Unauthenticated,
            Code::PermissionDenied => ErrorCode::PermissionDenied,
            Code::NotFound => ErrorCode::NotFound,
            Code::FailedPrecondition => ErrorCode::FailedPrecondition,
            Code::AlreadyExists => ErrorCode::AlreadyExists,
            Code::Aborted => ErrorCode::Aborted,
            Code::ResourceExhausted => ErrorCode::ResourceExhausted,
            Code::Unavailable | Code::Cancelled | Code::DeadlineExceeded => ErrorCode::Unavailable,
            Code::Unimplemented => ErrorCode::Unimplemented,
            _ => ErrorCode::Internal,
        };
        OperationError::new(code, error.message())
    }
}
