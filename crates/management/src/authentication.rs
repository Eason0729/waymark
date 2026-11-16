//! Account and browser-authentication contracts shared by HTTP and local callers.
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
    pub enrollment_lifetime: Duration,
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
            enrollment_lifetime: Duration::from_secs(600),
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

    pub(crate) fn validate(&self) -> AuthResult<()> {
        let lifetimes = [
            self.session_lifetime,
            self.challenge_lifetime,
            self.enrollment_lifetime,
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
            Err(AuthError::new(400, "authentication_policy_invalid"))
        }
    }
}

#[derive(Debug)]
pub struct AuthError {
    pub status: u16,
    pub code: &'static str,
    pub details: Option<serde_json::Value>,
}
pub type AuthResult<T> = Result<T, AuthError>;
impl AuthError {
    pub(crate) fn new(status: u16, code: &'static str) -> Self {
        Self {
            status,
            code,
            details: None,
        }
    }
    pub(crate) fn unavailable() -> Self {
        Self::new(503, "authentication_unavailable")
    }
}
impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}
impl std::error::Error for AuthError {}
impl From<waymark_protocol::OperationError> for AuthError {
    fn from(_: waymark_protocol::OperationError) -> Self {
        Self::unavailable()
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
/// A dashboard account command with its re-authentication proof.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct AccountRequest {
    pub proof: Option<Proof>,
    pub command: AccountCommand,
}

/// Account and security commands available from the dashboard (Command pattern).
/// `application::accounts` executes each one in a single authentication transaction.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub enum AccountCommand {
    /// An administrator enrolls a new user.
    EnrollUser {
        name: String,
        password: String,
        admin: bool,
    },
    /// An administrator changes another user's administrator or disabled status.
    ChangeStatus {
        user_id: String,
        admin: Option<bool>,
        disabled: Option<bool>,
    },
    DeleteUser {
        user_id: String,
    },
    ResetPassword {
        user_id: String,
        password: String,
    },
    ResetMfa {
        user_id: String,
    },
    /// The acting user changes their own password.
    ChangePassword {
        new_password: String,
    },
    /// Start TOTP enrollment with 6- or 8-digit codes.
    EnrollTotp {
        digits: u32,
    },
    ConfirmTotp {
        enrollment_id: String,
        totp: String,
    },
    CancelTotp {
        enrollment_id: String,
    },
    DisableTotp,
    ReplaceRecoveryCodes,
    RevokeSession {
        session_id: String,
    },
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
/// Tokens are available to adapters only for Set-Cookie, never serialized as JSON.
pub struct BrowserLogin {
    pub body: serde_json::Value,
    pub session_token: Option<Zeroizing<String>>,
    pub dashboard_token: Option<Zeroizing<String>>,
    pub challenge_token: Option<Zeroizing<String>>,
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
