//! The one error type of management. `code` is the identifier clients see; `kind` is what each
//! adapter turns into its own status. HTTP shows `Unavailable` and `Internal` errors only as
//! `service_unavailable`.

/// How an error is classified for every adapter.
///
/// | Kind | HTTP | gRPC |
/// |---|---|---|
/// | `InvalidArgument` | 400 | `InvalidArgument` |
/// | `Unauthenticated` | 401 | `Unauthenticated` |
/// | `PermissionDenied` | 403 | `PermissionDenied` |
/// | `NotFound` | 404 | `NotFound` |
/// | `FailedPrecondition` | 409 | `FailedPrecondition` |
/// | `AlreadyExists` | 409 | `AlreadyExists` |
/// | `Aborted` | 409 | `Aborted` |
/// | `Gone` | 410 | `FailedPrecondition` |
/// | `ResourceExhausted` | 429 | `ResourceExhausted` |
/// | `Unavailable` | 503 | `Unavailable` |
/// | `Internal` | 503 | `Internal` |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    InvalidArgument,
    Unauthenticated,
    PermissionDenied,
    NotFound,
    FailedPrecondition,
    AlreadyExists,
    Aborted,
    Gone,
    ResourceExhausted,
    Unavailable,
    Internal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    // Requests.
    InvalidRequest,

    // Lifecycle and configuration.
    ServiceStopped,
    StorageFailure,
    BackgroundTaskFailed,
    StateFilePermissions,
    HostnameInvalid,
    HostnameOutsideZone,
    HostnameUsed,
    AuthenticationPolicyInvalid,
    AuthenticationRequiresOperatorSetup,
    EncryptionFailed,
    PasswordWorkerFailed,

    // Sign-in and sessions.
    AuthenticationLimit,
    TokenInvalid,

    // Accounts.
    UserUnknown,

    // Installations.
    RefreshTokenInvalid,
    RequestIdReused,

    // Interconnect.
    AccessTokenRevoked,
    ConnectionReplaced,

    // OAuth.
    OAuthUrlInvalid,
    OAuthClientInvalid,
    OAuthRedirectInvalid,
    OAuthMetadataUnavailable,
    InvalidClientMetadata,
    InvalidRedirectUri,
    InvalidScope,
    InvalidTarget,
    UnsupportedResponseType,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    /// The identifier clients see.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::ServiceStopped => "service_stopped",
            Self::StorageFailure => "storage_failure",
            Self::BackgroundTaskFailed => "background_task_failed",
            Self::StateFilePermissions => "state_file_permissions",
            Self::HostnameInvalid => "hostname_invalid",
            Self::HostnameOutsideZone => "hostname_outside_zone",
            Self::HostnameUsed => "hostname_used",
            Self::AuthenticationPolicyInvalid => "authentication_policy_invalid",
            Self::AuthenticationRequiresOperatorSetup => "authentication_requires_operator_setup",
            Self::EncryptionFailed => "encryption_failed",
            Self::PasswordWorkerFailed => "password_worker_failed",
            Self::AuthenticationLimit => "authentication_limit",
            Self::TokenInvalid => "token_invalid",
            Self::UserUnknown => "user_unknown",
            Self::RefreshTokenInvalid => "refresh_token_invalid",
            Self::RequestIdReused => "request_id_reused",
            Self::AccessTokenRevoked => "access_token_revoked",
            Self::ConnectionReplaced => "connection_replaced",
            Self::OAuthUrlInvalid => "oauth_url_invalid",
            Self::OAuthClientInvalid => "oauth_client_invalid",
            Self::OAuthRedirectInvalid => "oauth_redirect_invalid",
            Self::OAuthMetadataUnavailable => "oauth_metadata_unavailable",
            Self::InvalidClientMetadata => "invalid_client_metadata",
            Self::InvalidRedirectUri => "invalid_redirect_uri",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidTarget => "invalid_target",
            Self::UnsupportedResponseType => "unsupported_response_type",
        }
    }

    pub fn kind(&self) -> Kind {
        match self {
            Self::InvalidRequest
            | Self::HostnameInvalid
            | Self::HostnameOutsideZone
            | Self::AuthenticationPolicyInvalid
            | Self::OAuthUrlInvalid
            | Self::OAuthClientInvalid
            | Self::OAuthRedirectInvalid
            | Self::InvalidClientMetadata
            | Self::InvalidRedirectUri
            | Self::InvalidScope
            | Self::InvalidTarget
            | Self::UnsupportedResponseType => Kind::InvalidArgument,
            Self::TokenInvalid | Self::RefreshTokenInvalid | Self::AccessTokenRevoked => {
                Kind::Unauthenticated
            }
            Self::UserUnknown => Kind::NotFound,
            Self::StateFilePermissions
            | Self::AuthenticationRequiresOperatorSetup
            | Self::RequestIdReused => Kind::FailedPrecondition,
            Self::HostnameUsed => Kind::AlreadyExists,
            Self::ConnectionReplaced => Kind::Aborted,
            Self::AuthenticationLimit => Kind::ResourceExhausted,
            Self::ServiceStopped | Self::OAuthMetadataUnavailable => Kind::Unavailable,
            Self::StorageFailure
            | Self::BackgroundTaskFailed
            | Self::EncryptionFailed
            | Self::PasswordWorkerFailed => Kind::Internal,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Error {}
