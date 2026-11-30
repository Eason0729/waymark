//! Account and browser-authentication contracts shared by HTTP and local callers.
use crate::management::error::{Error, Kind, Result};
use crate::protocol::{ErrorCode, OperationError};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use zeroize::Zeroizing;

/// Secret used to encrypt TOTP secrets and stored retry results, and to key recovery-code
/// digests. Keep it outside the database and reuse it after restart.
#[derive(Clone)]
pub struct EncryptionKey(pub(crate) Zeroizing<[u8; 32]>);
impl EncryptionKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

/// Deployment limits and lifetimes for accounts, sign-in, TOTP enrollment and installations.
#[derive(Clone)]
pub struct AuthenticationPolicy {
    pub issuer: String,
    pub minimum_password_length: usize,
    pub maximum_password_length: usize,
    pub session_lifetime: Duration,
    pub challenge_lifetime: Duration,
    pub totp_enrollment_lifetime: Duration,
    pub installation_lifetime: Duration,
    pub oauth_access_token_lifetime: Duration,
    pub challenge_attempts: u32,
    pub recovery_code_count: usize,
    pub maximum_records: usize,
    pub password_workers: usize,
}
impl Default for AuthenticationPolicy {
    fn default() -> Self {
        Self {
            issuer: "Waymark".into(),
            minimum_password_length: 1,
            maximum_password_length: 1024,
            session_lifetime: Duration::from_secs(14 * 86400),
            challenge_lifetime: Duration::from_secs(300),
            totp_enrollment_lifetime: Duration::from_secs(600),
            installation_lifetime: Duration::from_secs(600),
            oauth_access_token_lifetime: Duration::from_secs(3600),
            challenge_attempts: 5,
            recovery_code_count: 10,
            maximum_records: 10000,
            password_workers: 2,
        }
    }
}
impl AuthenticationPolicy {
    const MAXIMUM_LIFETIME: Duration = Duration::from_secs(366 * 86400);

    pub(crate) fn validate(&self) -> Result<()> {
        let lifetimes = [
            self.session_lifetime,
            self.challenge_lifetime,
            self.totp_enrollment_lifetime,
            self.installation_lifetime,
            self.oauth_access_token_lifetime,
        ];
        let valid = (1..=4096).contains(&self.minimum_password_length)
            // The maximum must admit a generated bootstrap password of at least 43 characters.
            && (self.minimum_password_length.max(43)..=4096).contains(&self.maximum_password_length)
            && !self.issuer.is_empty()
            && (1..=100).contains(&self.recovery_code_count)
            && self.challenge_attempts > 0
            && (1..=32).contains(&self.password_workers)
            && self.maximum_records > 0
            && lifetimes
                .iter()
                .all(|d| (1..=Self::MAXIMUM_LIFETIME.as_secs()).contains(&d.as_secs()));
        if valid {
            Ok(())
        } else {
            Err(Error::AuthenticationPolicyInvalid)
        }
    }
}

/// Why a request was refused; each adapter maps it to its own status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    InvalidRequest,
    Unauthenticated,
    Forbidden,
    NotFound,
    Conflict,
    Gone,
    RateLimited,
    Unavailable,
}

#[derive(Debug)]
pub struct AuthError {
    pub kind: ErrorKind,
    pub code: &'static str,
    pub details: Option<serde_json::Value>,
}
pub type AuthResult<T> = Result<T, AuthError>;
impl AuthError {
    pub(crate) fn new(kind: ErrorKind, code: &'static str) -> Self {
        Self {
            kind,
            code,
            details: None,
        }
    }
    /// A refused Core operation. Its reason becomes the code only when listed in `reasons`,
    /// fixed identifiers safe to show; any other reason becomes `fallback`.
    pub(crate) fn operation(
        error: OperationError,
        reasons: &[&'static str],
        fallback: &'static str,
    ) -> Self {
        let kind = match error.code {
            ErrorCode::Unauthenticated => ErrorKind::Unauthenticated,
            ErrorCode::PermissionDenied => ErrorKind::Forbidden,
            ErrorCode::NotFound => ErrorKind::NotFound,
            ErrorCode::FailedPrecondition => ErrorKind::Conflict,
            _ => ErrorKind::Unavailable,
        };
        let code = reasons
            .iter()
            .find(|reason| **reason == error.reason)
            .copied()
            .unwrap_or(fallback);
        Self::new(kind, code)
    }
}
impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}
impl std::error::Error for AuthError {}
/// Adapters still answer with `AuthError`.
impl From<Error> for AuthError {
    fn from(error: Error) -> Self {
        let kind = match error.kind() {
            Kind::InvalidArgument => ErrorKind::InvalidRequest,
            Kind::Unauthenticated => ErrorKind::Unauthenticated,
            Kind::PermissionDenied => ErrorKind::Forbidden,
            Kind::NotFound => ErrorKind::NotFound,
            Kind::FailedPrecondition | Kind::AlreadyExists | Kind::Aborted => ErrorKind::Conflict,
            Kind::Gone => ErrorKind::Gone,
            Kind::ResourceExhausted => ErrorKind::RateLimited,
            Kind::Unavailable | Kind::Internal => ErrorKind::Unavailable,
        };
        let mut converted = Self::new(kind, error.code());
        if let Error::PasswordPolicy {
            minimum_length,
            maximum_length,
        } = error
        {
            converted.details = Some(serde_json::json!({
                "minimum_length": minimum_length,
                "maximum_length": maximum_length,
                "length_unit": "utf8_bytes",
            }));
        }
        converted
    }
}
/// Storage and lifecycle failures keep their reason; any other reason is internal.
impl From<OperationError> for AuthError {
    fn from(error: OperationError) -> Self {
        Self::operation(
            error,
            &["service_stopped", "storage_failure"],
            "authentication_unavailable",
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct User {
    pub id: String,
    pub name: String,
    pub admin: bool,
    pub disabled: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AccountSecurity {
    pub totp_enabled: bool,
    pub recovery_codes_remaining: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Session {
    pub id: String,
    pub user_id: String,
    pub created_at: String,
    pub expires_at: String,
    pub revoked: bool,
}
/// Re-authentication for sensitive commands: the acting user's password and, when MFA is
/// active, exactly one TOTP or recovery code.
#[derive(Deserialize, Serialize, utoipa::ToSchema, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_code: Option<String>,
}
#[derive(Serialize, utoipa::ToSchema)]
pub struct TotpEnrollment {
    pub id: String,
    pub expires_at: String,
    pub secret: String,
    pub uri: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct RecoveryCode {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub used: bool,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct RecoveryCodes {
    pub security: AccountSecurity,
    pub codes: Vec<RecoveryCode>,
}

/// Bootstrap delivery is deliberately not Debug or Serialize. The process prints it once.
pub struct BootstrapAccount {
    pub name: String,
    pub password: Zeroizing<String>,
}
/// A sign-in result: a session, or a second-factor challenge. Tokens are available to
/// adapters only for Set-Cookie, never serialized as JSON.
pub enum BrowserLogin {
    Session {
        info: SessionInfo,
        session_token: Zeroizing<String>,
        dashboard_token: Zeroizing<String>,
    },
    Challenge {
        challenge: LoginChallenge,
        challenge_token: Zeroizing<String>,
    },
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct SessionInfo {
    pub user: User,
    pub session_id: String,
    pub expires_at: String,
    pub redirect_url: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct LoginChallenge {
    pub challenge_id: String,
    pub expires_at: String,
    pub methods: Vec<String>,
}

/// `POST /interconnect/install` response.
#[derive(Serialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct InstallResponse {
    pub id: String,
    pub installation_token: String,
    pub url: String,
    pub expires_at: String,
}
/// `POST /interconnect/confirm` response, sealed for a retried confirmation.
#[derive(Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ConfirmResponse {
    pub client_id: String,
    pub refresh_token: String,
}
/// `POST /interconnect/refresh` response.
#[derive(Serialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct RefreshResponse {
    pub refresh_token: String,
    pub access_token: String,
    pub expires_at: String,
    pub installation_secret: String,
}

// Debug omits the tokens.
impl std::fmt::Debug for InstallResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallResponse").finish_non_exhaustive()
    }
}
impl std::fmt::Debug for ConfirmResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfirmResponse").finish_non_exhaustive()
    }
}
impl std::fmt::Debug for RefreshResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshResponse").finish_non_exhaustive()
    }
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct InstallationDetails {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked: Option<bool>,
    /// The installation has an open Interconnect session.
    pub connected: bool,
    /// Core's own installation, used by its local Docker proxy; it cannot be deleted.
    pub used_by_core: bool,
}
