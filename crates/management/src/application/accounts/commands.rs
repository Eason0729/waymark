//! One handler per `AccountCommand`. Each runs inside the authentication transaction after the
//! actor's authority and proof are verified, and returns the JSON result.
use crate::{
    application::{
        authentication::{
            Authentication, TOTP_DIGITS, accept_totp_step, account_security, cancel_pending_proofs,
            issue_recovery_codes, timestamp, totp_context,
        },
        new_id,
    },
    authentication::*,
    persistence::{Account, AuthenticationSnapshot, Enrollment},
};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use serde_json::{Value, json};

/// Everything a handler needs besides the snapshot and the command's own fields.
pub(super) struct CommandContext<'a> {
    pub authentication: &'a Authentication,
    pub actor: &'a Account,
    /// The Argon2 hash of the command's new password, computed before the transaction.
    pub password_hash: Option<String>,
    pub at: i64,
}

pub(super) fn apply(
    snapshot: &mut AuthenticationSnapshot,
    command: &AccountCommand,
    context: CommandContext,
) -> AuthResult<Value> {
    use AccountCommand::*;
    match command {
        EnrollUser { name, admin, .. } => enroll_user(snapshot, context, name, *admin),
        ChangeStatus {
            user_id,
            admin,
            disabled,
        } => change_status(snapshot, user_id, *admin, *disabled),
        DeleteUser { user_id } => delete_user(snapshot, user_id),
        ResetPassword { user_id, .. } => reset_password(snapshot, context, user_id),
        ResetMfa { user_id } => reset_mfa(snapshot, context, user_id),
        ChangePassword { .. } => change_password(snapshot, context),
        EnrollTotp { digits } => enroll_totp(snapshot, context, *digits),
        ConfirmTotp {
            enrollment_id,
            totp,
        } => confirm_totp(snapshot, context, enrollment_id, totp),
        CancelTotp { enrollment_id } => cancel_totp(snapshot, context, enrollment_id),
        DisableTotp => disable_totp(snapshot, context),
        ReplaceRecoveryCodes => replace_recovery_codes(snapshot, context),
        RevokeSession { session_id } => revoke_session(snapshot, context, session_id),
    }
}

fn enroll_user(
    snapshot: &mut AuthenticationSnapshot,
    context: CommandContext,
    name: &str,
    admin: bool,
) -> AuthResult<Value> {
    if name.is_empty() || name.len() > 200 {
        return Err(AuthError::new(400, "name_invalid"));
    }
    if snapshot
        .accounts
        .values()
        .any(|account| account.name == name)
    {
        return Err(AuthError::new(409, "name_unavailable"));
    }
    if snapshot.accounts.len() >= context.authentication.policy.maximum_records {
        return Err(AuthError::new(429, "authentication_limit"));
    }
    let account = Account {
        user_id: new_id(),
        name: name.to_owned(),
        admin,
        enabled: true,
        password_hash: context
            .password_hash
            .expect("hashed before the transaction"),
        revision: 1,
        credential_generation: 1,
        totp_secret: None,
        totp_digits: 6,
        recovery_set: None,
    };
    let result = json!(User::from(&account));
    snapshot.save_account(account);
    Ok(result)
}

fn change_status(
    snapshot: &mut AuthenticationSnapshot,
    user_id: &str,
    admin: Option<bool>,
    disabled: Option<bool>,
) -> AuthResult<Value> {
    if admin.is_none() && disabled.is_none() {
        return Err(AuthError::new(400, "invalid_request"));
    }
    let mut account = snapshot.account(user_id)?;
    let enabled = !disabled.unwrap_or(!account.enabled);
    let admin = admin.unwrap_or(account.admin);
    let loses_administration = account.enabled && account.admin && (!enabled || !admin);
    if loses_administration && snapshot.enabled_administrator_count() == 1 {
        return Err(AuthError::new(409, "last_enabled_administrator"));
    }
    if account.enabled != enabled || account.admin != admin {
        account.revision += 1;
    }
    if account.enabled && !enabled {
        cancel_pending_proofs(snapshot, &mut account);
        snapshot.revoke_browser_sessions(&account.user_id);
        snapshot.revoke_oauth_approvals(&account.user_id);
    }
    account.enabled = enabled;
    account.admin = admin;
    let result = json!(User::from(&account));
    snapshot.save_account(account);
    Ok(result)
}

fn delete_user(snapshot: &mut AuthenticationSnapshot, user_id: &str) -> AuthResult<Value> {
    let Some(account) = snapshot.accounts.get(user_id) else {
        return Ok(applied(true));
    };
    if account.enabled && account.admin && snapshot.enabled_administrator_count() == 1 {
        return Err(AuthError::new(409, "last_enabled_administrator"));
    }
    snapshot.accounts.remove(user_id);
    snapshot.revoke_oauth_approvals(user_id);
    snapshot
        .oauth_approvals
        .retain(|_, approval| approval.user_id != user_id);
    snapshot
        .browser_sessions
        .retain(|_, row| row.user_id != user_id);
    snapshot
        .login_challenges
        .retain(|_, row| row.user_id != user_id);
    snapshot
        .authentication_enrollments
        .retain(|_, row| row.user_id != user_id);
    snapshot
        .recovery_codes
        .retain(|_, row| row.user_id != user_id);
    snapshot
        .accepted_totp_steps
        .retain(|_, row| row.user_id != user_id);
    Ok(applied(false))
}

fn reset_password(
    snapshot: &mut AuthenticationSnapshot,
    context: CommandContext,
    user_id: &str,
) -> AuthResult<Value> {
    let mut account = other_account(snapshot, &context, user_id)?;
    replace_password(snapshot, &mut account, context);
    let result = json!(User::from(&account));
    snapshot.save_account(account);
    Ok(result)
}

fn change_password(
    snapshot: &mut AuthenticationSnapshot,
    context: CommandContext,
) -> AuthResult<Value> {
    let mut account = snapshot.account(&context.actor.user_id)?;
    replace_password(snapshot, &mut account, context);
    let result = json!(account_security(snapshot, &account));
    snapshot.save_account(account);
    Ok(result)
}

fn replace_password(
    snapshot: &mut AuthenticationSnapshot,
    account: &mut Account,
    context: CommandContext,
) {
    account.password_hash = context
        .password_hash
        .expect("hashed before the transaction");
    account.revision += 1;
    cancel_pending_proofs(snapshot, account);
}

fn reset_mfa(
    snapshot: &mut AuthenticationSnapshot,
    context: CommandContext,
    user_id: &str,
) -> AuthResult<Value> {
    let mut account = other_account(snapshot, &context, user_id)?;
    remove_second_factor(snapshot, &mut account);
    let result = json!(User::from(&account));
    snapshot.save_account(account);
    Ok(result)
}

fn disable_totp(
    snapshot: &mut AuthenticationSnapshot,
    context: CommandContext,
) -> AuthResult<Value> {
    let mut account = snapshot.account(&context.actor.user_id)?;
    require_totp(&account)?;
    remove_second_factor(snapshot, &mut account);
    let result = json!(account_security(snapshot, &account));
    snapshot.save_account(account);
    Ok(result)
}

/// Remove TOTP, recovery codes and pending enrollments. The revision changes only when
/// something was removed, so resetting an account without MFA is a no-op.
fn remove_second_factor(snapshot: &mut AuthenticationSnapshot, account: &mut Account) {
    let changed =
        account.totp_secret.is_some() || snapshot.has_pending_enrollment(&account.user_id);
    account.totp_secret = None;
    account.recovery_set = None;
    snapshot
        .accepted_totp_steps
        .retain(|_, step| step.user_id != account.user_id);
    cancel_pending_proofs(snapshot, account);
    if changed {
        account.revision += 1;
    }
}

fn enroll_totp(
    snapshot: &mut AuthenticationSnapshot,
    context: CommandContext,
    digits: u32,
) -> AuthResult<Value> {
    if !TOTP_DIGITS.contains(&digits) {
        return Err(AuthError::new(400, "totp_digits_invalid"));
    }
    let account = snapshot.account(&context.actor.user_id)?;
    if account.totp_secret.is_some() {
        return Err(AuthError::new(409, "totp_already_enabled"));
    }
    snapshot.cancel_pending_enrollments(&account.user_id);
    let policy = &context.authentication.policy;
    let mut secret = [0u8; 20];
    OsRng.fill_bytes(&mut secret);
    let enrollment = Enrollment {
        id: new_id(),
        user_id: account.user_id.clone(),
        secret: context
            .authentication
            .key
            .seal(&totp_context(&account.user_id), &secret)?,
        digits,
        credential_generation: account.credential_generation,
        expires_at: context.at + policy.enrollment_lifetime.as_secs() as i64,
        state: Enrollment::PENDING.into(),
    };
    let secret = data_encoding::BASE32_NOPAD.encode(&secret);
    let result = json!(TotpEnrollment {
        id: enrollment.id.clone(),
        expires_at: timestamp(enrollment.expires_at),
        uri: otpauth_uri(&policy.issuer, &account.name, &secret, digits),
        secret,
    });
    snapshot
        .authentication_enrollments
        .insert(enrollment.id.clone(), enrollment);
    Ok(result)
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

fn confirm_totp(
    snapshot: &mut AuthenticationSnapshot,
    context: CommandContext,
    enrollment_id: &str,
    totp: &str,
) -> AuthResult<Value> {
    let mut account = snapshot.account(&context.actor.user_id)?;
    let enrollment = snapshot
        .authentication_enrollments
        .get(enrollment_id)
        .filter(|enrollment| enrollment.user_id == account.user_id)
        .cloned()
        .ok_or_else(|| AuthError::new(404, "enrollment_unknown"))?;
    let confirmable = enrollment.is_pending(context.at)
        && enrollment.credential_generation == account.credential_generation
        && account.totp_secret.is_none();
    if !confirmable {
        return Err(AuthError::new(409, "enrollment_unavailable"));
    }
    let key = &context.authentication.key;
    let secret = key.unseal(&totp_context(&account.user_id), &enrollment.secret)?;
    accept_totp_step(
        snapshot,
        &account,
        &secret,
        enrollment.digits,
        totp,
        context.at,
    )?;
    account.totp_secret = Some(enrollment.secret);
    account.totp_digits = enrollment.digits;
    account.revision += 1;
    // Cancels every pending enrollment, including this one, before confirming this one.
    cancel_pending_proofs(snapshot, &mut account);
    snapshot
        .authentication_enrollments
        .get_mut(enrollment_id)
        .expect("exists")
        .state = Enrollment::CONFIRMED.into();
    let result = issue_recovery_codes(snapshot, &mut account, context.authentication);
    snapshot.save_account(account);
    Ok(result)
}

fn cancel_totp(
    snapshot: &mut AuthenticationSnapshot,
    context: CommandContext,
    enrollment_id: &str,
) -> AuthResult<Value> {
    let account = snapshot.account(&context.actor.user_id)?;
    let enrollment = snapshot
        .authentication_enrollments
        .get_mut(enrollment_id)
        .filter(|enrollment| enrollment.user_id == account.user_id)
        .ok_or_else(|| AuthError::new(404, "enrollment_unknown"))?;
    if enrollment.state == Enrollment::CONFIRMED {
        return Err(AuthError::new(409, "enrollment_unavailable"));
    }
    let already_cancelled = enrollment.state == Enrollment::CANCELLED;
    enrollment.state = Enrollment::CANCELLED.into();
    Ok(applied(already_cancelled))
}

fn replace_recovery_codes(
    snapshot: &mut AuthenticationSnapshot,
    context: CommandContext,
) -> AuthResult<Value> {
    let mut account = snapshot.account(&context.actor.user_id)?;
    require_totp(&account)?;
    account.revision += 1;
    cancel_pending_proofs(snapshot, &mut account);
    let result = issue_recovery_codes(snapshot, &mut account, context.authentication);
    snapshot.save_account(account);
    Ok(result)
}

/// Users revoke their own sessions; administrators may revoke any session.
fn revoke_session(
    snapshot: &mut AuthenticationSnapshot,
    context: CommandContext,
    session_id: &str,
) -> AuthResult<Value> {
    let actor = context.actor;
    let session = snapshot
        .browser_sessions
        .get_mut(session_id)
        .filter(|session| session.user_id == actor.user_id || actor.admin)
        .ok_or_else(|| AuthError::new(404, "session_unknown"))?;
    let already_revoked = session.revoked;
    session.revoked = true;
    Ok(applied(already_revoked))
}

fn applied(already_applied: bool) -> Value {
    let status = if already_applied {
        "already_applied"
    } else {
        "applied"
    };
    json!({"status": status})
}

/// Administrators use self-service commands for their own password and MFA.
fn other_account(
    snapshot: &AuthenticationSnapshot,
    context: &CommandContext,
    user_id: &str,
) -> AuthResult<Account> {
    if user_id == context.actor.user_id {
        return Err(AuthError::new(400, "use_self_service"));
    }
    snapshot.account(user_id)
}

fn require_totp(account: &Account) -> AuthResult<()> {
    if account.totp_secret.is_none() {
        return Err(AuthError::new(409, "totp_not_enabled"));
    }
    Ok(())
}
