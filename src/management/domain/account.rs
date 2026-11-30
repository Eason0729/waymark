//! Accounts: dashboard access, administrators and TOTP enrollment.

/// A user and its credentials.
#[derive(Clone)]
pub(crate) struct Account {
    pub user_id: String,
    pub name: String,
    pub admin: bool,
    pub enabled: bool,
    pub password_hash: String,
    pub revision: i64,
    /// Incremented when the password or factors change; pending proofs bound to an older
    /// generation (login challenges, TOTP enrollments) stop working.
    pub credential_generation: i64,
    pub totp_secret: Option<Vec<u8>>,
    /// Code length of the confirmed TOTP factor: 6 or 8.
    pub totp_digits: u32,
    pub recovery_set: Option<String>,
}
