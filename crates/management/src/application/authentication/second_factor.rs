//! TOTP verification with single-use steps, and recovery codes.
use super::Authentication;
use crate::{
    application::new_id,
    authentication::{AccountSecurity, AuthError, AuthResult},
    persistence::{AcceptedStep, Account, AuthenticationSnapshot, RecoveryCode},
};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const TOTP_STEP_SECONDS: i64 = 30;

/// Encryption context for an account's TOTP secret.
pub(crate) fn totp_context(user_id: &str) -> String {
    format!("totp:{user_id}")
}

/// TOTP code lengths an authenticator may use.
pub(crate) const TOTP_DIGITS: [u32; 2] = [6, 8];

/// RFC 6238 with SHA-1 and 6 or 8 digits. Accepts the current step and one step either side.
pub(crate) fn totp_step(secret: &[u8], code: &str, at: i64, digits: u32) -> Option<i64> {
    if !TOTP_DIGITS.contains(&digits)
        || code.len() != digits as usize
        || !code.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let current = at / TOTP_STEP_SECONDS;
    [current, current - 1, current + 1]
        .into_iter()
        .filter(|step| *step >= 0)
        .find(|step| {
            bool::from(
                totp_code(secret, *step, digits)
                    .as_bytes()
                    .ct_eq(code.as_bytes()),
            )
        })
}

fn totp_code(secret: &[u8], step: i64, digits: u32) -> String {
    let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(secret).expect("HMAC key");
    mac.update(&(step as u64).to_be_bytes());
    let output = mac.finalize().into_bytes();
    let offset = (output[19] & 15) as usize;
    let truncated = u32::from_be_bytes(output[offset..offset + 4].try_into().expect("four bytes"));
    let width = digits as usize;
    format!("{:0width$}", (truncated & 0x7fffffff) % 10u32.pow(digits))
}

/// Accept a TOTP code once. Each enrollment keeps a durable high-water mark and rejects older
/// steps too, so a restart or backward clock correction cannot resurrect a consumed code.
pub(crate) fn accept_totp_step(
    snapshot: &mut AuthenticationSnapshot,
    account: &Account,
    secret: &[u8],
    digits: u32,
    code: &str,
    at: i64,
) -> AuthResult<()> {
    let failed = || AuthError::new(401, "authentication_failed");
    let step = totp_step(secret, code, at, digits).ok_or_else(failed)?;
    let factor_id = Sha256::digest(secret).to_vec();
    let previous = snapshot
        .accepted_totp_steps
        .values_mut()
        .find(|accepted| accepted.user_id == account.user_id && accepted.factor_id == factor_id);
    if let Some(previous) = previous {
        if step <= previous.step {
            return Err(failed());
        }
        previous.step = step;
        return Ok(());
    }
    let accepted = AcceptedStep {
        id: new_id(),
        user_id: account.user_id.clone(),
        factor_id,
        step,
    };
    snapshot
        .accepted_totp_steps
        .insert(accepted.id.clone(), accepted);
    Ok(())
}

/// Verify the account's second factor: nothing without MFA, otherwise exactly one TOTP code or
/// unused recovery code. A successful factor is consumed.
pub(crate) fn verify_second_factor(
    snapshot: &mut AuthenticationSnapshot,
    account: &Account,
    authentication: &Authentication,
    totp: Option<&str>,
    recovery_code: Option<&str>,
    at: i64,
) -> AuthResult<()> {
    match (&account.totp_secret, totp, recovery_code) {
        (None, None, None) => Ok(()),
        (Some(sealed_secret), Some(code), None) => {
            let secret = authentication
                .key
                .unseal(&totp_context(&account.user_id), sealed_secret)?;
            accept_totp_step(snapshot, account, &secret, account.totp_digits, code, at)
        }
        (Some(_), None, Some(code)) => consume_recovery_code(
            snapshot,
            account,
            &authentication.key.keyed_digest(code.as_bytes()),
        ),
        _ => Err(AuthError::new(401, "authentication_failed")),
    }
}

fn consume_recovery_code(
    snapshot: &mut AuthenticationSnapshot,
    account: &Account,
    code_hash: &[u8],
) -> AuthResult<()> {
    let record = snapshot
        .recovery_codes
        .values_mut()
        .find(|record| {
            account.uses_recovery_set(&record.set_id)
                && record.user_id == account.user_id
                && !record.used
                && bool::from(record.code_hash.ct_eq(code_hash))
        })
        .ok_or_else(|| AuthError::new(401, "authentication_failed"))?;
    record.used = true;
    Ok(())
}

/// Replace the account's recovery codes with a new set. Returns the codes once, in clear text.
pub(crate) fn issue_recovery_codes(
    snapshot: &mut AuthenticationSnapshot,
    account: &mut Account,
    authentication: &Authentication,
) -> Value {
    let set_id = new_id();
    account.recovery_set = Some(set_id.clone());
    let codes: Vec<_> = (0..authentication.policy.recovery_code_count)
        .map(|_| {
            let code = super::token();
            let record = RecoveryCode {
                id: new_id(),
                user_id: account.user_id.clone(),
                set_id: set_id.clone(),
                code_hash: authentication.key.keyed_digest(code.as_bytes()),
                used: false,
            };
            snapshot.recovery_codes.insert(record.id.clone(), record);
            crate::authentication::RecoveryCode {
                code: Some(code),
                used: false,
            }
        })
        .collect();
    json!(crate::authentication::RecoveryCodes {
        security: account_security(snapshot, account),
        codes,
    })
}

pub(crate) fn account_security(
    snapshot: &AuthenticationSnapshot,
    account: &Account,
) -> AccountSecurity {
    let recovery_codes_remaining = snapshot
        .recovery_codes
        .values()
        .filter(|code| {
            code.user_id == account.user_id && account.uses_recovery_set(&code.set_id) && !code.used
        })
        .count();
    AccountSecurity {
        totp_enabled: account.totp_secret.is_some(),
        recovery_codes_remaining,
    }
}

/// Password and factor changes invalidate pending proofs: login challenges and TOTP
/// enrollments bound to the previous credential generation stop working.
pub(crate) fn cancel_pending_proofs(snapshot: &mut AuthenticationSnapshot, account: &mut Account) {
    account.credential_generation += 1;
    snapshot.cancel_pending_enrollments(&account.user_id);
}

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
mod tests {
    use super::totp_step;
    #[test]
    fn rfc6238_sha1_vectors_accept_six_or_eight_digits_and_only_adjacent_steps() {
        let secret = b"12345678901234567890";
        // RFC 6238 Appendix B publishes eight digits; six-digit codes are their suffix.
        for (at, code) in [
            (59, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            for digits in [8, 6] {
                let code = &code[8 - digits as usize..];
                assert_eq!(totp_step(secret, code, at, digits), Some(at / 30));
                assert_eq!(totp_step(secret, code, at + 30, digits), Some(at / 30));
                assert_eq!(totp_step(secret, code, at + 60, digits), None);
            }
            assert_eq!(totp_step(secret, &code[2..], at, 8), None);
            assert_eq!(totp_step(secret, code, at, 7), None);
        }
    }
}
