//! Dashboard account changes. `Core::admit` checks the actor's authority and proof for every
//! change; `commands` holds one `Core` method per change.
mod commands;

use super::{
    authentication::{Authentication, Write, verify_second_factor},
    error,
    sign_in::{authenticate_dashboard, require_administrator},
};
use crate::management::{Core, authentication::*, persistence::Account};
use crate::protocol::{ErrorCode, OperationError};
use serde_json::json;
use zeroize::Zeroizing;

/// What a change requires besides an authenticated dashboard user.
#[derive(Clone, Copy, Default)]
struct Requirements<'a> {
    administrator: bool,
    /// `Some` when the change requires the actor's re-authentication.
    proof: Option<Option<&'a Proof>>,
    new_password: Option<&'a str>,
}

/// An admitted change: its open write transaction, the actor, and the new password's hash.
struct Admitted<'a> {
    write: Write<'a>,
    actor: Account,
    password_hash: Option<String>,
}

impl Core {
    /// Admit a change for the user of `dashboard_token`:
    /// 1. check the actor's authority;
    /// 2. verify the password proof and hash any new password, outside the transaction;
    /// 3. re-check the actor and consume the proof's second factor in the write transaction.
    async fn admit(
        &self,
        dashboard_token: &str,
        requirements: Requirements<'_>,
    ) -> AuthResult<Admitted<'_>> {
        let authentication = self.authentication()?;
        let admitted = {
            let (tx, at) = self.read_authentication().await?;
            authenticate_dashboard(&tx, dashboard_token, at).await?
        };
        if requirements.administrator {
            require_administrator(&admitted)?;
        }
        if let Some(proof) = requirements.proof {
            verify_password_proof(authentication, &admitted, proof).await?;
        }
        let password_hash = match requirements.new_password {
            Some(password) => Some(hash_new_password(authentication, password).await?),
            None => None,
        };
        let write = self.write_authentication().await?;
        let actor = authenticate_dashboard(&write.tx, dashboard_token, write.at).await?;
        if requirements.administrator {
            require_administrator(&actor)?;
        }
        if let Some(proof) = requirements.proof {
            consume_proof_factor(&write, authentication, &admitted, &actor, proof).await?;
        }
        Ok(Admitted {
            write,
            actor,
            password_hash,
        })
    }

    pub(crate) async fn require_admin(&self, user_id: &str) -> Result<(), OperationError> {
        if self.0.shutdown.is_cancelled() {
            return Err(error(ErrorCode::Unavailable, "service_stopped"));
        }
        if self.0.store.is_administrator(user_id).await? {
            Ok(())
        } else {
            Err(error(ErrorCode::PermissionDenied, "administrator_required"))
        }
    }
}

async fn verify_password_proof(
    authentication: &Authentication,
    actor: &Account,
    proof: Option<&Proof>,
) -> AuthResult<()> {
    let proof = proof.ok_or_else(|| AuthError::new(ErrorKind::InvalidRequest, "proof_required"))?;
    let valid = authentication
        .passwords
        .verify(
            Zeroizing::new(proof.password.clone()),
            actor.password_hash.clone(),
        )
        .await?;
    if !valid {
        return Err(AuthError::new(ErrorKind::Unauthenticated, "proof_failed"));
    }
    Ok(())
}

async fn hash_new_password(authentication: &Authentication, password: &str) -> AuthResult<String> {
    let policy = &authentication.policy;
    if !(policy.minimum_password_length..=policy.maximum_password_length).contains(&password.len())
    {
        let mut error = AuthError::new(ErrorKind::InvalidRequest, "password_policy");
        error.details = Some(json!({
            "minimum_length": policy.minimum_password_length,
            "maximum_length": policy.maximum_password_length,
            "length_unit": "utf8_bytes",
        }));
        return Err(error);
    }
    Ok(authentication
        .passwords
        .hash(Zeroizing::new(password.to_owned()))
        .await?)
}

/// The password proof was checked against the admitted account; it is void if the password
/// or factors changed since. Then consume the proof's second factor, if MFA is active.
async fn consume_proof_factor(
    write: &Write<'_>,
    authentication: &Authentication,
    admitted: &Account,
    actor: &Account,
    proof: Option<&Proof>,
) -> AuthResult<()> {
    let proof_failed = || AuthError::new(ErrorKind::Unauthenticated, "proof_failed");
    if actor.password_hash != admitted.password_hash
        || actor.credential_generation != admitted.credential_generation
    {
        return Err(proof_failed());
    }
    let proof = proof.ok_or_else(|| AuthError::new(ErrorKind::InvalidRequest, "proof_required"))?;
    verify_second_factor(
        &write.tx,
        actor,
        authentication,
        proof.totp.as_deref(),
        proof.recovery_code.as_deref(),
        write.at,
    )
    .await
    .map_err(|error| {
        if error.kind == ErrorKind::Unauthenticated {
            proof_failed()
        } else {
            error
        }
    })
}
