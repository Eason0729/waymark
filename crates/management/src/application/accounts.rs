//! Account provisioning, current authority, and authentication-configuration changes.
use super::state::*;
use crate::Core;
use waymark_protocol::{ErrorCode, OperationError};

impl Core {
    pub(crate) async fn require_admin(&self, id: &str) -> Result<(), OperationError> {
        if self.0.shutdown.is_cancelled() {
            return Err(error(ErrorCode::Unavailable, "service_stopped"));
        }
        let allowed = self.0.store.user(id).await?.is_some_and(|user| user.admin);
        if allowed {
            Ok(())
        } else {
            Err(error(ErrorCode::PermissionDenied, "administrator_required"))
        }
    }
}

use super::authentication::{
    consume_step, invalidate, issue_recovery, sealed, security, timestamp, unsealed, user,
};
use crate::authentication::*;
use crate::persistence::{Account, AuthenticationState, Enrollment};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
pub(super) fn apply_mutation(
    s: &mut AuthenticationState,
    actor: &Account,
    op: &AccountOperation,
    input: &SecurityMutation,
    password_hash: Option<String>,
    config: &AuthenticationConfig,
    at: i64,
) -> AuthResult<Value> {
    use AccountOperation::*;
    if let Create = op {
        let name = input
            .name
            .as_ref()
            .filter(|n| !n.is_empty() && n.len() <= 200)
            .ok_or_else(|| AuthError::new(400, "name_invalid"))?;
        if s.accounts.values().any(|a| &a.name == name) {
            return Err(AuthError::new(409, "name_unavailable"));
        }
        if s.accounts.len() >= config.maximum_records {
            return Err(AuthError::new(429, "authentication_limit"));
        }
        let a = Account {
            user_id: id(),
            name: name.clone(),
            admin: input.admin.unwrap_or(false),
            enabled: true,
            password_hash: password_hash.expect("hashed"),
            revision: 1,
            configuration: 1,
            totp_secret: None,
            recovery_set: None,
        };
        let result = json!(user(&a));
        s.accounts.insert(a.user_id.clone(), a);
        return Ok(result);
    }
    if let RevokeSession(id) = op {
        return super::browser::revoke(s, actor, id, &input.request_id);
    }
    let target = match op {
        Status(id) | ResetPassword(id) | ResetMfa(id) => id,
        _ => &actor.user_id,
    };
    if matches!(op, ResetPassword(_) | ResetMfa(_)) && target == &actor.user_id {
        return Err(AuthError::new(400, "use_self_service"));
    }
    let mut a = s
        .accounts
        .get(target)
        .cloned()
        .ok_or_else(|| AuthError::new(404, "user_unknown"))?;
    if let CancelTotp(id) = op {
        let e = s
            .authentication_enrollment
            .get_mut(id)
            .filter(|e| e.user_id == a.user_id)
            .ok_or_else(|| AuthError::new(404, "enrollment_unknown"))?;
        if e.state == "confirmed" {
            return Err(AuthError::new(409, "enrollment_unavailable"));
        }
        let status = if e.state == "cancelled" {
            "already_applied"
        } else {
            e.state = "cancelled".into();
            "applied"
        };
        return Ok(json!({"request_id":input.request_id,"status":status}));
    }
    let result = match op {
        Status(_) => {
            if input.admin.is_none() && input.disabled.is_none() {
                return Err(AuthError::new(400, "invalid_request"));
            }
            let enabled = !input.disabled.unwrap_or(!a.enabled);
            let admin = input.admin.unwrap_or(a.admin);
            if a.enabled
                && a.admin
                && (!enabled || !admin)
                && s.accounts.values().filter(|a| a.enabled && a.admin).count() == 1
            {
                return Err(AuthError::new(409, "last_enabled_administrator"));
            }
            if a.enabled != enabled || a.admin != admin {
                a.revision += 1;
            }
            if a.enabled && !enabled {
                invalidate(s, &mut a);
                for session in s
                    .browser_session
                    .values_mut()
                    .filter(|v| v.user_id == a.user_id)
                {
                    session.revoked = true;
                }
            }
            a.enabled = enabled;
            a.admin = admin;
            json!(user(&a))
        }
        Password | ResetPassword(_) => {
            a.password_hash = password_hash.expect("hashed");
            a.revision += 1;
            invalidate(s, &mut a);
            if matches!(op, Password) {
                json!(security(s, &a))
            } else {
                json!(user(&a))
            }
        }
        BeginTotp => {
            if a.totp_secret.is_some() {
                return Err(AuthError::new(409, "totp_already_enabled"));
            }
            for e in s
                .authentication_enrollment
                .values_mut()
                .filter(|e| e.user_id == a.user_id && e.state == "pending")
            {
                e.state = "cancelled".into();
            }
            let mut secret = [0u8; 20];
            OsRng.fill_bytes(&mut secret);
            let e = Enrollment {
                id: id(),
                user_id: a.user_id.clone(),
                secret: sealed(config, &format!("totp:{}", a.user_id), &secret)?,
                configuration: a.configuration,
                expires_at: at + config.enrollment_lifetime.as_secs() as i64,
                state: "pending".into(),
            };
            let secret = data_encoding::BASE32_NOPAD.encode(&secret);
            let mut uri = reqwest::Url::parse("otpauth://totp/").expect("constant URL");
            uri.set_path(&format!("{}:{}", config.issuer, a.name));
            uri.query_pairs_mut()
                .append_pair("secret", &secret)
                .append_pair("issuer", &config.issuer)
                .append_pair("algorithm", "SHA1")
                .append_pair("digits", "6")
                .append_pair("period", "30");
            let result = json!({"id":e.id,"expires_at":timestamp(e.expires_at),"secret":secret,"uri":uri.as_str()});
            s.authentication_enrollment.insert(e.id.clone(), e);
            result
        }
        ConfirmTotp(id) => {
            let e = s
                .authentication_enrollment
                .get(id)
                .filter(|e| e.user_id == a.user_id)
                .cloned()
                .ok_or_else(|| AuthError::new(404, "enrollment_unknown"))?;
            if e.state != "pending"
                || e.expires_at <= at
                || e.configuration != a.configuration
                || a.totp_secret.is_some()
            {
                return Err(AuthError::new(409, "enrollment_unavailable"));
            }
            let secret = unsealed(config, &format!("totp:{}", a.user_id), &e.secret)?;
            consume_step(s, &a, &secret, input.totp.as_deref().unwrap_or(""), at)?;
            a.totp_secret = Some(e.secret);
            a.revision += 1;
            invalidate(s, &mut a);
            s.authentication_enrollment
                .get_mut(id)
                .expect("exists")
                .state = "confirmed".into();
            issue_recovery(s, &mut a, config)
        }
        DisableTotp | ResetMfa(_) => {
            let changed = a.totp_secret.is_some()
                || s.authentication_enrollment
                    .values()
                    .any(|e| e.user_id == a.user_id && e.state == "pending");
            if matches!(op, DisableTotp) && a.totp_secret.is_none() {
                return Err(AuthError::new(409, "totp_not_enabled"));
            }
            a.totp_secret = None;
            a.recovery_set = None;
            s.accepted_totp_step
                .retain(|_, step| step.user_id != a.user_id);
            invalidate(s, &mut a);
            if changed {
                a.revision += 1;
            }
            if matches!(op, DisableTotp) {
                json!(security(s, &a))
            } else {
                json!(user(&a))
            }
        }
        ReplaceRecoveryCodes => {
            if a.totp_secret.is_none() {
                return Err(AuthError::new(409, "totp_not_enabled"));
            }
            a.revision += 1;
            invalidate(s, &mut a);
            issue_recovery(s, &mut a, config)
        }
        _ => unreachable!("handled"),
    };
    s.accounts.insert(a.user_id.clone(), a);
    Ok(result)
}
