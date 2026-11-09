//! Account and browser-authentication contracts shared by HTTP and local callers.
use serde::{Deserialize, Serialize};
use std::time::Duration;
use zeroize::Zeroizing;

/// Deployment policy. Keep the encryption key outside the database and reuse it after restart.
#[derive(Clone)]
pub struct AuthenticationConfig {
    pub encryption_key: Zeroizing<[u8; 32]>,
    pub issuer: String,
    pub minimum_password_length: usize,
    pub maximum_password_length: usize,
    pub session_lifetime: Duration,
    pub challenge_lifetime: Duration,
    pub enrollment_lifetime: Duration,
    pub installation_lifetime: Duration,
    pub challenge_attempts: u32,
    pub recovery_code_count: usize,
    pub maximum_records: usize,
    pub password_workers: usize,
}
impl AuthenticationConfig {
    pub fn new(encryption_key: [u8; 32]) -> Self {
        Self {
            encryption_key: Zeroizing::new(encryption_key),
            issuer: "Waymark".into(),
            minimum_password_length: 12,
            maximum_password_length: 1024,
            session_lifetime: Duration::from_secs(86400),
            challenge_lifetime: Duration::from_secs(300),
            enrollment_lifetime: Duration::from_secs(600),
            installation_lifetime: Duration::from_secs(600),
            challenge_attempts: 5,
            recovery_code_count: 10,
            maximum_records: 10000,
            password_workers: 2,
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
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountSecurity {
    pub totp_enabled: bool,
    pub recovery_codes_remaining: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub user_id: String,
    pub created_at: String,
    pub expires_at: String,
    pub revoked: bool,
}
#[derive(Deserialize, Serialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_code: Option<String>,
}
#[derive(Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SecurityMutation {
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<Proof>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
}
#[derive(Clone, Debug, Serialize)]
pub enum AccountOperation {
    Create,
    Status(String),
    ResetPassword(String),
    ResetMfa(String),
    Password,
    BeginTotp,
    ConfirmTotp(String),
    CancelTotp(String),
    DisableTotp,
    ReplaceRecoveryCodes,
    RevokeSession(String),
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
}
