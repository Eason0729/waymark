//! One `Core` method per dashboard account change. Each commits in the transaction `admit`
//! opened after checking the actor's authority and proof.
use super::Requirements;
use crate::management::{
    Core,
    application::{
        authentication::{
            TOTP_DIGITS, accept_totp_step, cancel_pending_proofs, issue_recovery_codes, timestamp,
            totp_context,
        },
        new_id,
    },
    authentication::*,
    persistence::{Account, AuthTx, Table, TotpEnrollmentRecord},
};
use argon2::password_hash::rand_core::{OsRng, RngCore};

const ADMINISTRATOR: Requirements = Requirements {
    administrator: true,
    proof: None,
    new_password: None,
};

impl Core {
    /// An administrator enrolls a new user.
    pub async fn enroll_user(
        &self,
        dashboard_token: &str,
        name: &str,
        password: &str,
        admin: bool,
    ) -> AuthResult<User> {
        let requirements = Requirements {
            new_password: Some(password),
            ..ADMINISTRATOR
        };
        let admitted = self.admit(dashboard_token, requirements).await?;
        if name.is_empty() || name.len() > 200 {
            return Err(AuthError::new(ErrorKind::InvalidRequest, "name_invalid"));
        }
        let tx = &admitted.write.tx;
        if tx.name_taken(name).await? {
            return Err(AuthError::new(ErrorKind::Conflict, "name_unavailable"));
        }
        let maximum = self.authentication()?.policy.maximum_records;
        if tx.full(Table::Accounts, maximum).await? {
            return Err(AuthError::new(
                ErrorKind::RateLimited,
                "authentication_limit",
            ));
        }
        let account = Account {
            user_id: new_id(),
            name: name.to_owned(),
            admin,
            enabled: true,
            password_hash: admitted.password_hash.clone().expect("hashed on admission"),
            revision: 1,
            credential_generation: 1,
            totp_secret: None,
            totp_digits: 6,
            recovery_set: None,
        };
        tx.insert_account(&account).await?;
        admitted.write.commit().await?;
        Ok(User::from(&account))
    }

    /// An administrator changes a user's administrator or disabled status. Disabling revokes
    /// the user's sessions and OAuth approvals.
    pub async fn change_user_status(
        &self,
        dashboard_token: &str,
        user_id: &str,
        admin: Option<bool>,
        disabled: Option<bool>,
    ) -> AuthResult<User> {
        let admitted = self.admit(dashboard_token, ADMINISTRATOR).await?;
        if admin.is_none() && disabled.is_none() {
            return Err(AuthError::new(ErrorKind::InvalidRequest, "invalid_request"));
        }
        let tx = &admitted.write.tx;
        let mut account = tx.existing_account(user_id).await?;
        let enabled = !disabled.unwrap_or(!account.enabled);
        let admin = admin.unwrap_or(account.admin);
        let loses_administration = account.enabled && account.admin && (!enabled || !admin);
        if loses_administration && tx.enabled_administrator_count().await? == 1 {
            return Err(AuthError::new(
                ErrorKind::Conflict,
                "last_enabled_administrator",
            ));
        }
        if account.enabled != enabled || account.admin != admin {
            account.revision += 1;
        }
        if account.enabled && !enabled {
            cancel_pending_proofs(tx, &mut account).await?;
            tx.revoke_browser_sessions(&account.user_id).await?;
            tx.revoke_oauth_approvals(&account.user_id).await?;
        }
        account.enabled = enabled;
        account.admin = admin;
        tx.save_account(&account).await?;
        admitted.write.commit().await?;
        Ok(User::from(&account))
    }

    /// An administrator deletes a user with everything that belongs to it. An unknown user
    /// is already deleted.
    pub async fn delete_user(&self, dashboard_token: &str, user_id: &str) -> AuthResult<()> {
        let admitted = self.admit(dashboard_token, ADMINISTRATOR).await?;
        let tx = &admitted.write.tx;
        let Some(account) = tx.account(user_id).await? else {
            return Ok(());
        };
        if account.enabled && account.admin && tx.enabled_administrator_count().await? == 1 {
            return Err(AuthError::new(
                ErrorKind::Conflict,
                "last_enabled_administrator",
            ));
        }
        tx.delete_account(user_id).await?;
        Ok(admitted.write.commit().await?)
    }

    /// An administrator replaces another user's password.
    pub async fn reset_password(
        &self,
        dashboard_token: &str,
        proof: Option<&Proof>,
        user_id: &str,
        password: &str,
    ) -> AuthResult<()> {
        let requirements = Requirements {
            proof: Some(proof),
            new_password: Some(password),
            ..ADMINISTRATOR
        };
        let admitted = self.admit(dashboard_token, requirements).await?;
        let tx = &admitted.write.tx;
        let mut account = other_account(tx, &admitted.actor, user_id).await?;
        let hash = admitted.password_hash.clone().expect("hashed on admission");
        replace_password(tx, &mut account, hash).await?;
        tx.save_account(&account).await?;
        Ok(admitted.write.commit().await?)
    }

    /// An administrator removes another user's TOTP and recovery codes.
    pub async fn reset_mfa(
        &self,
        dashboard_token: &str,
        proof: Option<&Proof>,
        user_id: &str,
    ) -> AuthResult<()> {
        let requirements = Requirements {
            proof: Some(proof),
            ..ADMINISTRATOR
        };
        let admitted = self.admit(dashboard_token, requirements).await?;
        let tx = &admitted.write.tx;
        let mut account = other_account(tx, &admitted.actor, user_id).await?;
        remove_second_factor(tx, &mut account).await?;
        tx.save_account(&account).await?;
        Ok(admitted.write.commit().await?)
    }

    /// The acting user changes their own password.
    pub async fn change_password(
        &self,
        dashboard_token: &str,
        proof: Option<&Proof>,
        new_password: &str,
    ) -> AuthResult<()> {
        let requirements = Requirements {
            proof: Some(proof),
            new_password: Some(new_password),
            ..Requirements::default()
        };
        let admitted = self.admit(dashboard_token, requirements).await?;
        let tx = &admitted.write.tx;
        let mut account = admitted.actor.clone();
        let hash = admitted.password_hash.clone().expect("hashed on admission");
        replace_password(tx, &mut account, hash).await?;
        tx.save_account(&account).await?;
        Ok(admitted.write.commit().await?)
    }

    /// Start TOTP enrollment with 6- or 8-digit codes.
    pub async fn enroll_totp(
        &self,
        dashboard_token: &str,
        proof: Option<&Proof>,
        digits: u32,
    ) -> AuthResult<TotpEnrollment> {
        let requirements = Requirements {
            proof: Some(proof),
            ..Requirements::default()
        };
        let admitted = self.admit(dashboard_token, requirements).await?;
        let (tx, at, account) = (&admitted.write.tx, admitted.write.at, &admitted.actor);
        if !TOTP_DIGITS.contains(&digits) {
            return Err(AuthError::new(
                ErrorKind::InvalidRequest,
                "totp_digits_invalid",
            ));
        }
        if account.totp_secret.is_some() {
            return Err(AuthError::new(ErrorKind::Conflict, "totp_already_enabled"));
        }
        tx.cancel_pending_totp_enrollments(&account.user_id).await?;
        let authentication = self.authentication()?;
        let policy = &authentication.policy;
        if tx
            .full(Table::TotpEnrollments, policy.maximum_records)
            .await?
        {
            return Err(AuthError::new(
                ErrorKind::RateLimited,
                "authentication_limit",
            ));
        }
        let mut secret = [0u8; 20];
        OsRng.fill_bytes(&mut secret);
        let enrollment = TotpEnrollmentRecord {
            id: new_id(),
            user_id: account.user_id.clone(),
            secret: authentication
                .key
                .seal(&totp_context(&account.user_id), &secret)?,
            digits,
            credential_generation: account.credential_generation,
            expires_at: at + policy.totp_enrollment_lifetime.as_secs() as i64,
            state: TotpEnrollmentRecord::PENDING.into(),
        };
        let secret = data_encoding::BASE32_NOPAD.encode(&secret);
        let result = TotpEnrollment {
            id: enrollment.id.clone(),
            expires_at: timestamp(enrollment.expires_at),
            uri: otpauth_uri(&policy.issuer, &account.name, &secret, digits),
            secret,
        };
        tx.insert_totp_enrollment(enrollment).await?;
        admitted.write.commit().await?;
        Ok(result)
    }

    /// Confirm a pending TOTP enrollment with its first code. Confirming relies on the proof given
    /// to start TOTP enrollment: it is the actor's own, short-lived, and void once the
    /// credentials change.
    pub async fn confirm_totp(
        &self,
        dashboard_token: &str,
        enrollment_id: &str,
        totp: &str,
    ) -> AuthResult<RecoveryCodes> {
        let admitted = self.admit(dashboard_token, Requirements::default()).await?;
        let (tx, at) = (&admitted.write.tx, admitted.write.at);
        let mut account = admitted.actor.clone();
        let enrollment = tx
            .totp_enrollment(enrollment_id)
            .await?
            .filter(|enrollment| enrollment.user_id == account.user_id)
            .ok_or_else(|| AuthError::new(ErrorKind::NotFound, "enrollment_unknown"))?;
        let confirmable = enrollment.is_pending(at)
            && enrollment.credential_generation == account.credential_generation
            && account.totp_secret.is_none();
        if !confirmable {
            return Err(AuthError::new(
                ErrorKind::Conflict,
                "enrollment_unavailable",
            ));
        }
        let authentication = self.authentication()?;
        let secret = authentication
            .key
            .unseal(&totp_context(&account.user_id), &enrollment.secret)?;
        accept_totp_step(tx, &account, &secret, enrollment.digits, totp, at).await?;
        account.totp_secret = Some(enrollment.secret);
        account.totp_digits = enrollment.digits;
        account.revision += 1;
        // Cancels every pending TOTP enrollment, including this one, before confirming this one.
        cancel_pending_proofs(tx, &mut account).await?;
        tx.set_totp_enrollment_state(enrollment_id, TotpEnrollmentRecord::CONFIRMED)
            .await?;
        let codes = issue_recovery_codes(tx, &mut account, authentication).await?;
        tx.save_account(&account).await?;
        admitted.write.commit().await?;
        Ok(codes)
    }

    /// Cancel the actor's TOTP enrollment unless it is confirmed.
    pub async fn cancel_totp(&self, dashboard_token: &str, enrollment_id: &str) -> AuthResult<()> {
        let admitted = self.admit(dashboard_token, Requirements::default()).await?;
        let tx = &admitted.write.tx;
        let enrollment = tx
            .totp_enrollment(enrollment_id)
            .await?
            .filter(|enrollment| enrollment.user_id == admitted.actor.user_id)
            .ok_or_else(|| AuthError::new(ErrorKind::NotFound, "enrollment_unknown"))?;
        if enrollment.state == TotpEnrollmentRecord::CONFIRMED {
            return Err(AuthError::new(
                ErrorKind::Conflict,
                "enrollment_unavailable",
            ));
        }
        tx.set_totp_enrollment_state(enrollment_id, TotpEnrollmentRecord::CANCELLED)
            .await?;
        Ok(admitted.write.commit().await?)
    }

    /// The acting user removes their TOTP and recovery codes.
    pub async fn disable_totp(
        &self,
        dashboard_token: &str,
        proof: Option<&Proof>,
    ) -> AuthResult<()> {
        let requirements = Requirements {
            proof: Some(proof),
            ..Requirements::default()
        };
        let admitted = self.admit(dashboard_token, requirements).await?;
        let tx = &admitted.write.tx;
        let mut account = admitted.actor.clone();
        require_totp(&account)?;
        remove_second_factor(tx, &mut account).await?;
        tx.save_account(&account).await?;
        Ok(admitted.write.commit().await?)
    }

    /// The acting user replaces their recovery codes.
    pub async fn replace_recovery_codes(
        &self,
        dashboard_token: &str,
        proof: Option<&Proof>,
    ) -> AuthResult<RecoveryCodes> {
        let requirements = Requirements {
            proof: Some(proof),
            ..Requirements::default()
        };
        let admitted = self.admit(dashboard_token, requirements).await?;
        let tx = &admitted.write.tx;
        let mut account = admitted.actor.clone();
        require_totp(&account)?;
        account.revision += 1;
        cancel_pending_proofs(tx, &mut account).await?;
        let codes = issue_recovery_codes(tx, &mut account, self.authentication()?).await?;
        tx.save_account(&account).await?;
        admitted.write.commit().await?;
        Ok(codes)
    }
}

async fn replace_password(tx: &AuthTx, account: &mut Account, hash: String) -> AuthResult<()> {
    account.password_hash = hash;
    account.revision += 1;
    Ok(cancel_pending_proofs(tx, account).await.map(drop)?)
}

/// Remove TOTP, recovery codes and pending enrollments. The revision changes only when
/// something was removed, so resetting an account without MFA is a no-op.
async fn remove_second_factor(tx: &AuthTx, account: &mut Account) -> AuthResult<()> {
    let had_totp = account.totp_secret.is_some();
    account.totp_secret = None;
    account.recovery_set = None;
    tx.delete_accepted_totp_steps(&account.user_id).await?;
    let cancelled = cancel_pending_proofs(tx, account).await?;
    if had_totp || cancelled {
        account.revision += 1;
    }
    Ok(())
}

fn otpauth_uri(issuer: &str, account_name: &str, secret: &str, digits: u32) -> String {
    let mut uri = reqwest::Url::parse("otpauth://totp/").expect("constant URL");
    uri.set_path(&format!("{issuer}:{account_name}"));
    uri.query_pairs_mut()
        .append_pair("secret", secret)
        .append_pair("issuer", issuer)
        .append_pair("algorithm", "SHA1")
        .append_pair("digits", &digits.to_string())
        .append_pair("period", "30");
    uri.into()
}

/// Administrators use self-service changes for their own password and MFA.
async fn other_account(tx: &AuthTx, actor: &Account, user_id: &str) -> AuthResult<Account> {
    if user_id == actor.user_id {
        return Err(AuthError::new(
            ErrorKind::InvalidRequest,
            "use_self_service",
        ));
    }
    Ok(tx.existing_account(user_id).await?)
}

fn require_totp(account: &Account) -> AuthResult<()> {
    if account.totp_secret.is_none() {
        return Err(AuthError::new(ErrorKind::Conflict, "totp_not_enabled"));
    }
    Ok(())
}
