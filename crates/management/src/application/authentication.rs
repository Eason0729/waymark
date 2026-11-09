//! Password work, authenticated security operations, and single-use MFA proofs.
use super::state::id;
use crate::{
    Core,
    authentication::*,
    persistence::{
        AcceptedStep, Account, AuthenticationState, DashboardMutation, RecoveryCodeRecord,
    },
};
use argon2::{
    Argon2, PasswordHasher, PasswordVerifier,
    password_hash::{
        PasswordHash, SaltString,
        rand_core::{OsRng, RngCore},
    },
};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

pub(crate) struct Authentication {
    pub config: AuthenticationConfig,
    pub workers: Arc<Semaphore>,
    pub dummy_hash: String,
}
pub(crate) fn now(service: &Core) -> i64 {
    service
        .0
        .now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after Unix epoch")
        .as_secs() as i64
}
pub(crate) fn timestamp(seconds: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .expect("validated deadline")
        .format(&time::format_description::well_known::Rfc3339)
        .expect("RFC3339")
}
pub(crate) fn token() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    data_encoding::BASE64URL_NOPAD.encode(&b)
}
pub(crate) fn digest(value: &str) -> Vec<u8> {
    Sha256::digest(value.as_bytes()).to_vec()
}
pub(crate) fn sealed(
    config: &AuthenticationConfig,
    context: &str,
    bytes: &[u8],
) -> AuthResult<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(config.encryption_key.as_ref())
        .map_err(|_| AuthError::unavailable())?;
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let mut result = nonce.to_vec();
    result.extend(
        cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: bytes,
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| AuthError::unavailable())?,
    );
    Ok(result)
}
pub(crate) fn unsealed(
    config: &AuthenticationConfig,
    context: &str,
    bytes: &[u8],
) -> AuthResult<Zeroizing<Vec<u8>>> {
    if bytes.len() < 24 {
        return Err(AuthError::unavailable());
    }
    let cipher = XChaCha20Poly1305::new_from_slice(config.encryption_key.as_ref())
        .map_err(|_| AuthError::unavailable())?;
    cipher
        .decrypt(
            XNonce::from_slice(&bytes[..24]),
            Payload {
                msg: &bytes[24..],
                aad: context.as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| AuthError::unavailable())
}
pub(crate) fn keyed_digest(config: &AuthenticationConfig, bytes: &[u8]) -> Vec<u8> {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(config.encryption_key.as_ref()).expect("HMAC key");
    mac.update(bytes);
    mac.finalize().into_bytes().to_vec()
}
async fn hash_password(
    password: Zeroizing<String>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> AuthResult<String> {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Argon2::default()
            .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
            .map(|v| v.to_string())
            .map_err(|_| AuthError::unavailable())
    })
    .await
    .map_err(|_| AuthError::unavailable())?
}
impl Core {
    pub(crate) fn authentication(&self) -> AuthResult<&Authentication> {
        self.ensure_running()?;
        self.0
            .authentication
            .get()
            .ok_or_else(AuthError::unavailable)
    }
    /// Configure authentication and initialize a new database once. Core prints a returned password
    /// in startup output. Existing accounts never receive a replacement password on startup.
    pub async fn initialize_authentication(
        &self,
        config: AuthenticationConfig,
    ) -> AuthResult<Option<BootstrapAccount>> {
        self.ensure_running()?;
        if self.0.authentication.get().is_some() {
            return Err(AuthError::new(409, "authentication_already_configured"));
        }
        if config.minimum_password_length == 0
            || config.maximum_password_length < config.minimum_password_length
            || config.maximum_password_length > 4096
            || config.maximum_password_length < 43
            || config.issuer.is_empty()
            || config.recovery_code_count == 0
            || config.recovery_code_count > 100
            || config.challenge_attempts == 0
            || config.password_workers == 0
            || config.password_workers > 32
            || config.maximum_records == 0
            || [
                config.session_lifetime,
                config.challenge_lifetime,
                config.enrollment_lifetime,
                config.installation_lifetime,
            ]
            .iter()
            .any(|d| d.as_secs() == 0 || d.as_secs() > 366 * 86400)
        {
            return Err(AuthError::new(400, "authentication_policy_invalid"));
        }
        let length = config.minimum_password_length.max(43);
        let password = Zeroizing::new(token().repeat(length.div_ceil(43))[..length].to_owned());
        let hash = hash_password(password.clone(), None).await?;
        let dummy_hash = hash_password(Zeroizing::new(token()), None).await?;
        let _guard = self.0.state.lock().await;
        self.ensure_running()?;
        if self.0.authentication.get().is_some() {
            return Err(AuthError::new(409, "authentication_already_configured"));
        }
        let check = sealed(&config, "authentication-key", b"Waymark authentication")?;
        let created = self
            .0
            .store
            .initialize_authentication(&hash, &check, |bytes| {
                if unsealed(&config, "authentication-key", bytes)?.as_slice()
                    == b"Waymark authentication"
                {
                    Ok(())
                } else {
                    Err(AuthError::unavailable())
                }
            })
            .await?;
        self.0
            .authentication
            .set(Authentication {
                workers: Arc::new(Semaphore::new(config.password_workers)),
                config,
                dummy_hash,
            })
            .map_err(|_| AuthError::unavailable())?;
        Ok(created.then(|| BootstrapAccount {
            name: "admin".into(),
            password,
        }))
    }
    pub(crate) async fn verify_password(
        &self,
        password: Zeroizing<String>,
        hash: String,
    ) -> AuthResult<bool> {
        let auth = self.authentication()?;
        let permit = auth
            .workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| AuthError::new(429, "authentication_limit"))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            PasswordHash::new(&hash).is_ok_and(|h| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &h)
                    .is_ok()
            })
        })
        .await
        .map_err(|_| AuthError::unavailable())
    }
}
pub(crate) fn user(a: &Account) -> User {
    User {
        id: a.user_id.clone(),
        name: a.name.clone(),
        admin: a.admin,
        disabled: !a.enabled,
    }
}
pub(crate) fn security(s: &AuthenticationState, a: &Account) -> AccountSecurity {
    AccountSecurity {
        totp_enabled: a.totp_secret.is_some(),
        recovery_codes_remaining: s
            .recovery_code
            .values()
            .filter(|c| {
                c.user_id == a.user_id && Some(&c.set_id) == a.recovery_set.as_ref() && !c.used
            })
            .count(),
    }
}
pub(crate) fn invalidate(s: &mut AuthenticationState, a: &mut Account) {
    a.configuration += 1;
    for e in s
        .authentication_enrollment
        .values_mut()
        .filter(|e| e.user_id == a.user_id && e.state == "pending")
    {
        e.state = "cancelled".into();
    }
}
pub(crate) fn totp_step(secret: &[u8], code: &str, at: i64) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    for step in [at / 30, at / 30 - 1, at / 30 + 1] {
        if step < 0 {
            continue;
        }
        let mut h = <Hmac<sha1::Sha1> as Mac>::new_from_slice(secret).expect("HMAC key");
        h.update(&(step as u64).to_be_bytes());
        let output = h.finalize().into_bytes();
        let offset = (output[19] & 15) as usize;
        let value =
            (u32::from_be_bytes(output[offset..offset + 4].try_into().expect("four bytes"))
                & 0x7fffffff)
                % 1_000_000;
        if bool::from(format!("{value:06}").as_bytes().ct_eq(code.as_bytes())) {
            return Some(step);
        }
    }
    None
}
pub(super) fn consume_step(
    s: &mut AuthenticationState,
    a: &Account,
    secret: &[u8],
    code: &str,
    at: i64,
) -> AuthResult<()> {
    let step =
        totp_step(secret, code, at).ok_or_else(|| AuthError::new(401, "authentication_failed"))?;
    let factor = Sha256::digest(secret).to_vec();
    // Preserve a durable high-water mark for each enrollment. Reject older steps too,
    // so a restart or backward wall-clock correction cannot resurrect a consumed code.
    if let Some(previous) = s
        .accepted_totp_step
        .values_mut()
        .find(|x| x.user_id == a.user_id && x.configuration_id == factor)
    {
        if step <= previous.step {
            return Err(AuthError::new(401, "authentication_failed"));
        }
        previous.step = step;
        return Ok(());
    }
    let value = AcceptedStep {
        id: id(),
        user_id: a.user_id.clone(),
        configuration_id: factor,
        step,
    };
    s.accepted_totp_step.insert(value.id.clone(), value);
    Ok(())
}
pub(crate) fn consume_factor(
    s: &mut AuthenticationState,
    a: &Account,
    config: &AuthenticationConfig,
    totp: Option<&str>,
    recovery: Option<&str>,
    at: i64,
) -> AuthResult<()> {
    match (&a.totp_secret, totp, recovery) {
        (None, None, None) => Ok(()),
        (Some(secret), Some(code), None) => {
            let secret = unsealed(config, &format!("totp:{}", a.user_id), secret)?;
            consume_step(s, a, &secret, code, at)
        }
        (Some(_), None, Some(code)) => {
            let hash = keyed_digest(config, code.as_bytes());
            let record = s
                .recovery_code
                .values_mut()
                .find(|r| {
                    r.user_id == a.user_id
                        && Some(&r.set_id) == a.recovery_set.as_ref()
                        && !r.used
                        && bool::from(r.code_hash.ct_eq(&hash))
                })
                .ok_or_else(|| AuthError::new(401, "authentication_failed"))?;
            record.used = true;
            Ok(())
        }
        _ => Err(AuthError::new(401, "authentication_failed")),
    }
}
pub(super) fn issue_recovery(
    s: &mut AuthenticationState,
    a: &mut Account,
    config: &AuthenticationConfig,
) -> Value {
    let set = id();
    a.recovery_set = Some(set.clone());
    let codes: Vec<_> = (0..config.recovery_code_count)
        .map(|_| {
            let code = token();
            let r = RecoveryCodeRecord {
                id: id(),
                user_id: a.user_id.clone(),
                set_id: set.clone(),
                code_hash: keyed_digest(config, code.as_bytes()),
                used: false,
            };
            s.recovery_code.insert(r.id.clone(), r);
            json!({"code":code,"used":false})
        })
        .collect();
    json!({"security":security(s,a),"codes":codes})
}

impl Core {
    /// Execute an account/security mutation with current authority and durable successful retries.
    pub async fn mutate_account(
        &self,
        session_token: &str,
        operation: AccountOperation,
        input: SecurityMutation,
    ) -> AuthResult<Value> {
        let auth = self.authentication()?;
        if input.request_id.is_empty() || input.request_id.len() > 200 {
            return Err(AuthError::new(400, "request_id_invalid"));
        }
        let encoded = Zeroizing::new(
            serde_json::to_vec(&(&operation, &input))
                .map_err(|_| AuthError::new(400, "invalid_request"))?,
        );
        let fingerprint = keyed_digest(&auth.config, &encoded);
        // Recover committed results before checking obsolete password hashes or factor proofs.
        let initial = {
            let _guard = self.0.state.lock().await;
            self.0
                .store
                .with_authentication(now(self), |s| {
                    let at = now(self);
                    let actor = super::browser::acting(s, session_token, at)?.clone();
                    require_operation_authority(&actor, &operation)?;
                    if let Some(v) =
                        recover(s, &actor, &input.request_id, &fingerprint, &auth.config, at)?
                    {
                        return Ok(Ok(v));
                    }
                    Ok(Err(actor))
                })
                .await?
        };
        let actor = match initial {
            Ok(v) => return Ok(v),
            Err(a) => a,
        };
        let needs_proof = !matches!(
            operation,
            AccountOperation::Create
                | AccountOperation::Status(_)
                | AccountOperation::CancelTotp(_)
                | AccountOperation::RevokeSession(_)
        );
        if needs_proof {
            let proof = input
                .proof
                .as_ref()
                .ok_or_else(|| AuthError::new(400, "proof_required"))?;
            if !self
                .verify_password(
                    Zeroizing::new(proof.password.clone()),
                    actor.password_hash.clone(),
                )
                .await?
            {
                return Err(AuthError::new(401, "proof_failed"));
            }
        }
        let new_password = match operation {
            AccountOperation::Create | AccountOperation::ResetPassword(_) => {
                input.password.as_ref()
            }
            AccountOperation::Password => input.new_password.as_ref(),
            _ => None,
        };
        let password_hash = if matches!(
            operation,
            AccountOperation::Create
                | AccountOperation::Password
                | AccountOperation::ResetPassword(_)
        ) {
            let p = new_password.ok_or_else(|| AuthError::new(400, "password_required"))?;
            if p.len() < auth.config.minimum_password_length
                || p.len() > auth.config.maximum_password_length
            {
                let mut error = AuthError::new(400, "password_policy");
                error.details = Some(
                    json!({"minimum_length":auth.config.minimum_password_length,"maximum_length":auth.config.maximum_password_length,"length_unit":"utf8_bytes"}),
                );
                return Err(error);
            }
            let permit = auth
                .workers
                .clone()
                .try_acquire_owned()
                .map_err(|_| AuthError::new(429, "authentication_limit"))?;
            Some(hash_password(Zeroizing::new(p.clone()), Some(permit)).await?)
        } else {
            None
        };
        let mut coordinator = self.0.state.lock().await;
        let at = now(self);
        let (result, revision) = self
            .0
            .store
            .with_authentication(now(self), |s| {
                let current = super::browser::acting(s, session_token, at)?.clone();
                require_operation_authority(&current, &operation)?;
                if let Some(v) = recover(
                    s,
                    &current,
                    &input.request_id,
                    &fingerprint,
                    &auth.config,
                    at,
                )? {
                    return Ok((v, None));
                }
                if needs_proof
                    && (current.password_hash != actor.password_hash
                        || current.configuration != actor.configuration)
                {
                    return Err(AuthError::new(401, "proof_failed"));
                }
                let mut candidate = s.clone();
                if needs_proof {
                    let p = input.proof.as_ref().expect("proof checked");
                    consume_factor(
                        &mut candidate,
                        &current,
                        &auth.config,
                        p.totp.as_deref(),
                        p.recovery_code.as_deref(),
                        at,
                    )
                    .map_err(|e| {
                        if e.status == 401 {
                            AuthError::new(401, "proof_failed")
                        } else {
                            e
                        }
                    })?;
                }
                let mut result = super::accounts::apply_mutation(
                    &mut candidate,
                    &current,
                    &operation,
                    &input,
                    password_hash.clone(),
                    &auth.config,
                    at,
                )?;
                let mut record = DashboardMutation {
                    id: history_id(&current.user_id, &input.request_id),
                    actor_id: current.user_id.clone(),
                    input_hash: fingerprint.clone(),
                    result: Vec::new(),
                    expires_at: at + 86400,
                    enrollment_id: None,
                    recovery_set: None,
                };
                if let AccountOperation::BeginTotp = operation {
                    record.enrollment_id = result["id"].as_str().map(str::to_owned);
                }
                if matches!(
                    operation,
                    AccountOperation::ConfirmTotp(_) | AccountOperation::ReplaceRecoveryCodes
                ) {
                    record.recovery_set = candidate.accounts[&current.user_id].recovery_set.clone();
                }
                record.result = sealed(
                    &auth.config,
                    &record.id,
                    &serde_json::to_vec(&result).map_err(|_| AuthError::unavailable())?,
                )?;
                candidate
                    .dashboard_mutation
                    .insert(record.id.clone(), record);
                if candidate.dashboard_mutation.len() > auth.config.maximum_records {
                    return Err(AuthError::new(429, "authentication_limit"));
                }
                let changed = matches!(
                    operation,
                    AccountOperation::Status(_) | AccountOperation::RevokeSession(_)
                );
                if changed {
                    candidate.authentication_version += 1;
                }
                let revision = changed.then_some(candidate.authentication_version as u64);
                *s = candidate;
                // Never serialize cookie or password material into this result.
                Ok((std::mem::take(&mut result), revision))
            })
            .await?;
        if let Some(revision) = revision {
            coordinator.authentication_version = revision;
            Self::notify_authentication(&mut coordinator);
        }
        Ok(result)
    }
}
fn require_operation_authority(a: &Account, op: &AccountOperation) -> AuthResult<()> {
    if matches!(
        op,
        AccountOperation::Create
            | AccountOperation::Status(_)
            | AccountOperation::ResetPassword(_)
            | AccountOperation::ResetMfa(_)
    ) && !a.admin
    {
        return Err(AuthError::new(403, "administrator_required"));
    }
    Ok(())
}
pub(crate) fn history_id(actor: &str, request: &str) -> String {
    data_encoding::HEXLOWER.encode(&Sha256::digest(
        format!("{}:{actor}{request}", actor.len()).as_bytes(),
    ))
}
pub(crate) fn recover(
    s: &AuthenticationState,
    actor: &Account,
    request: &str,
    fingerprint: &[u8],
    config: &AuthenticationConfig,
    at: i64,
) -> AuthResult<Option<Value>> {
    let key = history_id(&actor.user_id, request);
    let Some(h) = s.dashboard_mutation.get(&key).filter(|h| h.expires_at > at) else {
        return Ok(None);
    };
    if !bool::from(h.input_hash.ct_eq(fingerprint)) {
        return Err(AuthError::new(409, "request_id_reused"));
    }
    if let Some(id) = &h.enrollment_id
        && !s
            .authentication_enrollment
            .get(id)
            .is_some_and(|e| e.state == "pending" && e.expires_at > at)
    {
        return Err(AuthError::new(409, "security_result_unavailable"));
    }
    if h.recovery_set.is_some() && h.recovery_set != actor.recovery_set {
        return Err(AuthError::new(409, "security_result_unavailable"));
    }
    let bytes = unsealed(config, &h.id, &h.result)?;
    let mut result: Value = serde_json::from_slice(&bytes).map_err(|_| AuthError::unavailable())?;
    if let Some(codes) = result.get_mut("codes").and_then(Value::as_array_mut) {
        for code in codes {
            let hash = keyed_digest(
                config,
                code["code"]
                    .as_str()
                    .ok_or_else(AuthError::unavailable)?
                    .as_bytes(),
            );
            if s.recovery_code
                .values()
                .any(|c| c.code_hash == hash && c.used)
            {
                code.as_object_mut().expect("object").remove("code");
                code["used"] = true.into();
            }
        }
    }
    Ok(Some(result))
}

#[cfg(test)]
mod tests {
    use super::totp_step;
    #[test]
    fn rfc6238_sha1_vectors_use_six_digits_and_only_adjacent_steps() {
        let secret = b"12345678901234567890";
        // RFC 6238 Appendix B publishes eight digits; v1 uses their six-digit suffix.
        for (at, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(totp_step(secret, code, at), Some(at / 30));
            assert_eq!(totp_step(secret, code, at + 30), Some(at / 30));
            assert_eq!(totp_step(secret, code, at + 60), None);
        }
    }
}
