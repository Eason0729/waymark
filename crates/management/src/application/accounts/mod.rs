//! Dashboard account commands. `execute_account_command` checks authority and proof for every
//! command; `commands` holds one handler per command.
mod commands;

use super::{
    authentication::{Authentication, verify_second_factor},
    error,
    sign_in::authenticate_dashboard,
};
use crate::{
    Core,
    authentication::*,
    persistence::{Account, AuthenticationSnapshot},
};
use serde_json::{Value, json};
use waymark_protocol::{ErrorCode, OperationError};
use zeroize::Zeroizing;

impl AccountCommand {
    fn requires_administrator(&self) -> bool {
        matches!(
            self,
            Self::EnrollUser { .. }
                | Self::ChangeStatus { .. }
                | Self::DeleteUser { .. }
                | Self::ResetPassword { .. }
                | Self::ResetMfa { .. }
        )
    }

    /// Commands that change credentials or factors require the actor's proof.
    fn requires_proof(&self) -> bool {
        !matches!(
            self,
            Self::EnrollUser { .. }
                | Self::ChangeStatus { .. }
                | Self::DeleteUser { .. }
                | Self::CancelTotp { .. }
                | Self::RevokeSession { .. }
        )
    }

    fn new_password(&self) -> Option<&str> {
        match self {
            Self::EnrollUser { password, .. } | Self::ResetPassword { password, .. } => {
                Some(password)
            }
            Self::ChangePassword { new_password } => Some(new_password),
            _ => None,
        }
    }

    /// Commands that can end a browser session send `authentication_changed` to clients.
    fn changes_authentication(&self) -> bool {
        matches!(
            self,
            Self::ChangeStatus { .. } | Self::DeleteUser { .. } | Self::RevokeSession { .. }
        )
    }
}

impl Core {
    /// Execute a dashboard account command for the user of `dashboard_token`:
    /// 1. check the actor's authority;
    /// 2. verify the password proof and hash any new password, outside the transaction;
    /// 3. re-check the actor, consume the proof's second factor, and commit the command.
    pub async fn execute_account_command(
        &self,
        dashboard_token: &str,
        request: AccountRequest,
    ) -> AuthResult<Value> {
        let authentication = self.authentication()?;
        let (actor, _) = self
            .transact_authentication(|snapshot, at| {
                let actor = authenticate_dashboard(snapshot, dashboard_token, at)?.clone();
                require_authority(&actor, &request.command)?;
                Ok(actor)
            })
            .await?;
        if request.command.requires_proof() {
            verify_password_proof(authentication, &actor, request.proof.as_ref()).await?;
        }
        let password_hash = match request.command.new_password() {
            Some(password) => Some(hash_new_password(authentication, password).await?),
            None => None,
        };
        let ((result, version), mut hub) = self
            .transact_authentication(|snapshot, at| {
                let commit = Commit {
                    authentication,
                    dashboard_token,
                    request: &request,
                    admitted: &actor,
                    password_hash,
                    at,
                };
                commit.run(snapshot)
            })
            .await?;
        if let Some(version) = version {
            hub.publish_authentication_version(version);
        }
        Ok(result)
    }

    pub(crate) async fn require_admin(&self, user_id: &str) -> Result<(), OperationError> {
        if self.0.shutdown.is_cancelled() {
            return Err(error(ErrorCode::Unavailable, "service_stopped"));
        }
        let allowed = self
            .0
            .store
            .user(user_id)
            .await?
            .is_some_and(|user| user.admin);
        if allowed {
            Ok(())
        } else {
            Err(error(ErrorCode::PermissionDenied, "administrator_required"))
        }
    }
}

fn require_authority(actor: &Account, command: &AccountCommand) -> AuthResult<()> {
    if command.requires_administrator() && !actor.admin {
        return Err(AuthError::new(403, "administrator_required"));
    }
    Ok(())
}

async fn verify_password_proof(
    authentication: &Authentication,
    actor: &Account,
    proof: Option<&Proof>,
) -> AuthResult<()> {
    let proof = proof.ok_or_else(|| AuthError::new(400, "proof_required"))?;
    let valid = authentication
        .passwords
        .verify(
            Zeroizing::new(proof.password.clone()),
            actor.password_hash.clone(),
        )
        .await?;
    if !valid {
        return Err(AuthError::new(401, "proof_failed"));
    }
    Ok(())
}

async fn hash_new_password(authentication: &Authentication, password: &str) -> AuthResult<String> {
    let policy = &authentication.policy;
    if !(policy.minimum_password_length..=policy.maximum_password_length).contains(&password.len())
    {
        let mut error = AuthError::new(400, "password_policy");
        error.details = Some(json!({
            "minimum_length": policy.minimum_password_length,
            "maximum_length": policy.maximum_password_length,
            "length_unit": "utf8_bytes",
        }));
        return Err(error);
    }
    authentication
        .passwords
        .hash(Zeroizing::new(password.to_owned()))
        .await
}

/// The second transaction of `execute_account_command`.
struct Commit<'a> {
    authentication: &'a Authentication,
    dashboard_token: &'a str,
    request: &'a AccountRequest,
    /// The actor as admitted by the first transaction, whose proof was verified.
    admitted: &'a Account,
    password_hash: Option<String>,
    at: i64,
}

impl Commit<'_> {
    /// Returns the result and, when clients must be told, the new authentication version.
    fn run(self, snapshot: &mut AuthenticationSnapshot) -> AuthResult<(Value, Option<u64>)> {
        let command = &self.request.command;
        let actor = authenticate_dashboard(snapshot, self.dashboard_token, self.at)?.clone();
        require_authority(&actor, command)?;
        if command.requires_proof() {
            self.consume_proof_factor(snapshot, &actor)?;
        }
        let context = commands::CommandContext {
            authentication: self.authentication,
            actor: &actor,
            password_hash: self.password_hash.clone(),
            at: self.at,
        };
        let result = commands::apply(snapshot, command, context)?;
        let version = command.changes_authentication().then(|| {
            snapshot.authentication_version += 1;
            snapshot.authentication_version as u64
        });
        Ok((result, version))
    }

    /// The password proof was checked against the admitted account; it is void if the password
    /// or factors changed since. Then consume the proof's second factor, if MFA is active.
    fn consume_proof_factor(
        &self,
        snapshot: &mut AuthenticationSnapshot,
        actor: &Account,
    ) -> AuthResult<()> {
        let proof_failed = || AuthError::new(401, "proof_failed");
        if actor.password_hash != self.admitted.password_hash
            || actor.credential_generation != self.admitted.credential_generation
        {
            return Err(proof_failed());
        }
        let proof = self.request.proof.as_ref().expect("proof verified");
        verify_second_factor(
            snapshot,
            actor,
            self.authentication,
            proof.totp.as_deref(),
            proof.recovery_code.as_deref(),
            self.at,
        )
        .map_err(|error| {
            if error.status == 401 {
                proof_failed()
            } else {
                error
            }
        })
    }
}
