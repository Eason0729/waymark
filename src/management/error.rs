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
    InvalidQuery,
    CookieInvalid,
    PeerAddressMissing,
    HostInvalid,
    CsrfInvalid,

    // Lifecycle and configuration.
    ServiceStopped,
    StorageFailure,
    BackgroundTaskFailed,
    StateFilePermissions,
    HostnameInvalid,
    HostnameOutsideZone,
    HostnameUsed,
    AuthenticationPolicyInvalid,
    AuthenticationAlreadyConfigured,
    AuthenticationRequiresOperatorSetup,
    /// Authentication is not configured yet.
    AuthenticationUnavailable,
    EncryptionFailed,
    PasswordWorkerFailed,

    // Sign-in and sessions.
    SessionInvalid,
    SessionUnknown,
    ChallengeUnavailable,
    AuthenticationFailed,
    AuthenticationLimit,
    AdministratorRequired,
    ReturnUrlInvalid,
    TokenInvalid,

    // Accounts.
    UserUnknown,
    NameInvalid,
    NameUnavailable,
    LastEnabledAdministrator,
    UseSelfService,
    PasswordPolicy {
        minimum_length: usize,
        maximum_length: usize,
    },
    ProofRequired,
    ProofFailed,
    EnrollmentUnknown,
    EnrollmentUnavailable,
    TotpDigitsInvalid,
    TotpAlreadyEnabled,
    TotpNotEnabled,

    // Installations.
    InstallationLimit,
    InstallationNameInvalid,
    InstallationUnknown,
    InstallationDecided,
    InstallationUnavailable,
    InstallationRevoked,
    InstallationDenied,
    InstallationNotInstalled,
    InstallationUsedByCore,
    InstallationConnected,
    InstallationHasRoutes,
    InstallationRecentlyConnected,
    RefreshTokenInvalid,
    RequestIdInvalid,
    RequestIdReused,

    // Interconnect.
    AccessTokenInvalid,
    AccessTokenRevoked,
    AccessTokenExpired,
    /// The access token of an open connection expired; the installation reconnects.
    ConnectionExpired,
    ConnectionClosed,
    ConnectionReplaced,
    CallCancelled,

    // Routes.
    LabelInvalid,
    LabelReserved,
    LabelUsed,
    LabelUsedByCore,
    RouteUnknown,
    RouteActive,
    RouteRecentlyOnline,

    // Cloudflare.
    CloudflareConfigurationInvalid,
    CloudflareAlreadyStarted,
    CloudflareNotStarted,
    CloudflareTimeout,
    CloudflareUnavailable,
    CloudflareTunnelConflict,
    TunnelNotProvisioned,
    TunnelIdInvalid,
    DnsRecordConflict,

    // OAuth.
    OAuthUrlInvalid,
    OAuthClientInvalid,
    OAuthRedirectInvalid,
    OAuthMetadataUnavailable,
    OAuthConsentUnknown,
    OAuthConsentDecided,
    OAuthConsentUnavailable,
    OAuthConsentUserMismatch,
    OAuthApprovalUnknown,
    InvalidClient,
    InvalidClientMetadata,
    InvalidRedirectUri,
    InvalidGrant,
    InvalidScope,
    InvalidTarget,
    UnsupportedGrantType,
    UnsupportedResponseType,
    TemporarilyUnavailable,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    /// The identifier clients see.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidQuery => "invalid_query",
            Self::CookieInvalid => "cookie_invalid",
            Self::PeerAddressMissing => "peer_address_missing",
            Self::HostInvalid => "host_invalid",
            Self::CsrfInvalid => "csrf_invalid",
            Self::ServiceStopped => "service_stopped",
            Self::StorageFailure => "storage_failure",
            Self::BackgroundTaskFailed => "background_task_failed",
            Self::StateFilePermissions => "state_file_permissions",
            Self::HostnameInvalid => "hostname_invalid",
            Self::HostnameOutsideZone => "hostname_outside_zone",
            Self::HostnameUsed => "hostname_used",
            Self::AuthenticationPolicyInvalid => "authentication_policy_invalid",
            Self::AuthenticationAlreadyConfigured => "authentication_already_configured",
            Self::AuthenticationRequiresOperatorSetup => "authentication_requires_operator_setup",
            Self::AuthenticationUnavailable => "authentication_unavailable",
            Self::EncryptionFailed => "encryption_failed",
            Self::PasswordWorkerFailed => "password_worker_failed",
            Self::SessionInvalid => "session_invalid",
            Self::SessionUnknown => "session_unknown",
            Self::ChallengeUnavailable => "challenge_unavailable",
            Self::AuthenticationFailed => "authentication_failed",
            Self::AuthenticationLimit => "authentication_limit",
            Self::AdministratorRequired => "administrator_required",
            Self::ReturnUrlInvalid => "return_url_invalid",
            Self::TokenInvalid => "token_invalid",
            Self::UserUnknown => "user_unknown",
            Self::NameInvalid => "name_invalid",
            Self::NameUnavailable => "name_unavailable",
            Self::LastEnabledAdministrator => "last_enabled_administrator",
            Self::UseSelfService => "use_self_service",
            Self::PasswordPolicy { .. } => "password_policy",
            Self::ProofRequired => "proof_required",
            Self::ProofFailed => "proof_failed",
            Self::EnrollmentUnknown => "enrollment_unknown",
            Self::EnrollmentUnavailable => "enrollment_unavailable",
            Self::TotpDigitsInvalid => "totp_digits_invalid",
            Self::TotpAlreadyEnabled => "totp_already_enabled",
            Self::TotpNotEnabled => "totp_not_enabled",
            Self::InstallationLimit => "installation_limit",
            Self::InstallationNameInvalid => "installation_name_invalid",
            Self::InstallationUnknown => "installation_unknown",
            Self::InstallationDecided => "installation_decided",
            Self::InstallationUnavailable => "installation_unavailable",
            Self::InstallationRevoked => "installation_revoked",
            Self::InstallationDenied => "installation_denied",
            Self::InstallationNotInstalled => "installation_not_installed",
            Self::InstallationUsedByCore => "installation_used_by_core",
            Self::InstallationConnected => "installation_connected",
            Self::InstallationHasRoutes => "installation_has_routes",
            Self::InstallationRecentlyConnected => "installation_recently_connected",
            Self::RefreshTokenInvalid => "refresh_token_invalid",
            Self::RequestIdInvalid => "request_id_invalid",
            Self::RequestIdReused => "request_id_reused",
            Self::AccessTokenInvalid => "access_token_invalid",
            Self::AccessTokenRevoked => "access_token_revoked",
            Self::AccessTokenExpired => "access_token_expired",
            Self::ConnectionExpired => "connection_expired",
            Self::ConnectionClosed => "connection_closed",
            Self::ConnectionReplaced => "connection_replaced",
            Self::CallCancelled => "call_cancelled",
            Self::LabelInvalid => "label_invalid",
            Self::LabelReserved => "label_reserved",
            Self::LabelUsed => "label_used",
            Self::LabelUsedByCore => "label_used_by_core",
            Self::RouteUnknown => "route_unknown",
            Self::RouteActive => "route_active",
            Self::RouteRecentlyOnline => "route_recently_online",
            Self::CloudflareConfigurationInvalid => "cloudflare_configuration_invalid",
            Self::CloudflareAlreadyStarted => "cloudflare_already_started",
            Self::CloudflareNotStarted => "cloudflare_not_started",
            Self::CloudflareTimeout => "cloudflare_timeout",
            Self::CloudflareUnavailable => "cloudflare_unavailable",
            Self::CloudflareTunnelConflict => "cloudflare_tunnel_conflict",
            Self::TunnelNotProvisioned => "tunnel_not_provisioned",
            Self::TunnelIdInvalid => "tunnel_id_invalid",
            Self::DnsRecordConflict => "dns_record_conflict",
            Self::OAuthUrlInvalid => "oauth_url_invalid",
            Self::OAuthClientInvalid => "oauth_client_invalid",
            Self::OAuthRedirectInvalid => "oauth_redirect_invalid",
            Self::OAuthMetadataUnavailable => "oauth_metadata_unavailable",
            Self::OAuthConsentUnknown => "oauth_consent_unknown",
            Self::OAuthConsentDecided => "oauth_consent_decided",
            Self::OAuthConsentUnavailable => "oauth_consent_unavailable",
            Self::OAuthConsentUserMismatch => "oauth_consent_user_mismatch",
            Self::OAuthApprovalUnknown => "oauth_approval_unknown",
            Self::InvalidClient => "invalid_client",
            Self::InvalidClientMetadata => "invalid_client_metadata",
            Self::InvalidRedirectUri => "invalid_redirect_uri",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidTarget => "invalid_target",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
        }
    }

    pub fn kind(&self) -> Kind {
        match self {
            Self::InvalidRequest
            | Self::InvalidQuery
            | Self::CookieInvalid
            | Self::PeerAddressMissing
            | Self::HostInvalid
            | Self::HostnameInvalid
            | Self::HostnameOutsideZone
            | Self::AuthenticationPolicyInvalid
            | Self::ReturnUrlInvalid
            | Self::NameInvalid
            | Self::UseSelfService
            | Self::PasswordPolicy { .. }
            | Self::ProofRequired
            | Self::TotpDigitsInvalid
            | Self::InstallationNameInvalid
            | Self::RequestIdInvalid
            | Self::LabelInvalid
            | Self::LabelReserved
            | Self::CloudflareConfigurationInvalid
            | Self::OAuthUrlInvalid
            | Self::OAuthClientInvalid
            | Self::OAuthRedirectInvalid
            | Self::InvalidClientMetadata
            | Self::InvalidRedirectUri
            | Self::InvalidGrant
            | Self::InvalidScope
            | Self::InvalidTarget
            | Self::UnsupportedGrantType
            | Self::UnsupportedResponseType => Kind::InvalidArgument,
            Self::SessionInvalid
            | Self::AuthenticationFailed
            | Self::TokenInvalid
            | Self::ProofFailed
            | Self::RefreshTokenInvalid
            | Self::AccessTokenInvalid
            | Self::AccessTokenRevoked
            | Self::AccessTokenExpired
            | Self::InvalidClient => Kind::Unauthenticated,
            Self::CsrfInvalid
            | Self::AdministratorRequired
            | Self::InstallationRevoked
            | Self::InstallationDenied
            | Self::OAuthConsentUserMismatch => Kind::PermissionDenied,
            Self::SessionUnknown
            | Self::UserUnknown
            | Self::EnrollmentUnknown
            | Self::InstallationUnknown
            | Self::RouteUnknown
            | Self::OAuthConsentUnknown
            | Self::OAuthApprovalUnknown => Kind::NotFound,
            Self::StateFilePermissions
            | Self::AuthenticationAlreadyConfigured
            | Self::AuthenticationRequiresOperatorSetup
            | Self::ChallengeUnavailable
            | Self::NameUnavailable
            | Self::LastEnabledAdministrator
            | Self::EnrollmentUnavailable
            | Self::TotpAlreadyEnabled
            | Self::TotpNotEnabled
            | Self::InstallationDecided
            | Self::InstallationNotInstalled
            | Self::InstallationUsedByCore
            | Self::InstallationConnected
            | Self::InstallationHasRoutes
            | Self::InstallationRecentlyConnected
            | Self::RequestIdReused
            | Self::RouteActive
            | Self::RouteRecentlyOnline
            | Self::CloudflareAlreadyStarted
            | Self::TunnelIdInvalid
            | Self::DnsRecordConflict
            | Self::OAuthConsentDecided
            | Self::OAuthConsentUnavailable => Kind::FailedPrecondition,
            Self::HostnameUsed | Self::LabelUsed | Self::LabelUsedByCore => Kind::AlreadyExists,
            Self::ConnectionReplaced => Kind::Aborted,
            Self::InstallationUnavailable => Kind::Gone,
            Self::AuthenticationLimit | Self::InstallationLimit | Self::TemporarilyUnavailable => {
                Kind::ResourceExhausted
            }
            Self::ServiceStopped
            | Self::AuthenticationUnavailable
            | Self::ConnectionExpired
            | Self::ConnectionClosed
            | Self::CallCancelled
            | Self::CloudflareNotStarted
            | Self::CloudflareTimeout
            | Self::CloudflareUnavailable
            | Self::CloudflareTunnelConflict
            | Self::TunnelNotProvisioned
            | Self::OAuthMetadataUnavailable => Kind::Unavailable,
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
