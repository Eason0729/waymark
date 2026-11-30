#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
mod authentication;
mod client_installation;
mod cloudflare;
mod cloudflare_support;
mod control;
mod dashboard;
mod http_routing;
mod installations;
mod oauth;
mod reconnect;
mod storage;

use zeroize::Zeroizing;

/// The JSON a handler would send for `value`.
fn to_json(value: impl serde::Serialize) -> serde_json::Value {
    serde_json::to_value(value).unwrap()
}

/// The parts of a sign-in result that tests read; panics on the other variant.
trait LoginParts {
    fn session_token(&self) -> Zeroizing<String>;
    fn dashboard_token(&self) -> Zeroizing<String>;
    fn challenge_id(&self) -> &str;
    fn challenge_token(&self) -> &str;
    fn is_challenge(&self) -> bool;
}
impl LoginParts for waymark::management::authentication::BrowserLogin {
    fn session_token(&self) -> Zeroizing<String> {
        match self {
            Self::Session { session_token, .. } => session_token.clone(),
            Self::Challenge { .. } => panic!("expected a session"),
        }
    }
    fn dashboard_token(&self) -> Zeroizing<String> {
        match self {
            Self::Session {
                dashboard_token, ..
            } => dashboard_token.clone(),
            Self::Challenge { .. } => panic!("expected a session"),
        }
    }
    fn challenge_id(&self) -> &str {
        match self {
            Self::Challenge { challenge, .. } => &challenge.challenge_id,
            Self::Session { .. } => panic!("expected a challenge"),
        }
    }
    fn challenge_token(&self) -> &str {
        match self {
            Self::Challenge {
                challenge_token, ..
            } => challenge_token,
            Self::Session { .. } => panic!("expected a challenge"),
        }
    }
    fn is_challenge(&self) -> bool {
        matches!(self, Self::Challenge { .. })
    }
}

fn with_test_clock(core: waymark::management::Core) -> waymark::management::Core {
    let wall = std::time::SystemTime::now();
    let start = tokio::time::Instant::now();
    core.with_clock(move || wall + start.elapsed())
}

/// A clock that follows Tokio's, so tests can advance it.
fn test_clock() -> std::sync::Arc<dyn Fn() -> std::time::SystemTime + Send + Sync> {
    let wall = std::time::SystemTime::now();
    let start = tokio::time::Instant::now();
    std::sync::Arc::new(move || wall + start.elapsed())
}

/// Test shorthand for the account methods of `Core`, one variant per method.
enum AccountCommand {
    EnrollUser {
        name: String,
        password: String,
        admin: bool,
    },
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
    ChangePassword {
        new_password: String,
    },
    EnrollTotp {
        digits: u32,
    },
    ConfirmTotp {
        enrollment_id: String,
        totp: String,
    },
    DisableTotp,
    ReplaceRecoveryCodes,
}
struct AccountRequest {
    proof: Option<waymark::management::authentication::Proof>,
    command: AccountCommand,
}
trait AccountCommands {
    /// Call the method for `request`; methods without a result return `null`.
    async fn execute_account_command(
        &self,
        token: &str,
        request: AccountRequest,
    ) -> waymark::management::error::Result<serde_json::Value>;
}
impl AccountCommands for waymark::management::Core {
    async fn execute_account_command(
        &self,
        token: &str,
        request: AccountRequest,
    ) -> waymark::management::error::Result<serde_json::Value> {
        use AccountCommand::*;
        use serde_json::{Value, json};
        let proof = request.proof.as_ref();
        Ok(match request.command {
            EnrollUser {
                name,
                password,
                admin,
            } => json!(self.enroll_user(token, &name, &password, admin).await?),
            ChangeStatus {
                user_id,
                admin,
                disabled,
            } => json!(
                self.change_user_status(token, &user_id, admin, disabled)
                    .await?
            ),
            DeleteUser { user_id } => {
                self.delete_user(token, &user_id).await?;
                Value::Null
            }
            ResetPassword { user_id, password } => {
                self.reset_password(token, proof, &user_id, &password)
                    .await?;
                Value::Null
            }
            ResetMfa { user_id } => {
                self.reset_mfa(token, proof, &user_id).await?;
                Value::Null
            }
            ChangePassword { new_password } => {
                self.change_password(token, proof, &new_password).await?;
                Value::Null
            }
            EnrollTotp { digits } => json!(self.enroll_totp(token, proof, digits).await?),
            ConfirmTotp {
                enrollment_id,
                totp,
            } => json!(self.confirm_totp(token, &enrollment_id, &totp).await?),
            DisableTotp => {
                self.disable_totp(token, proof).await?;
                Value::Null
            }
            ReplaceRecoveryCodes => json!(self.replace_recovery_codes(token, proof).await?),
        })
    }
}
