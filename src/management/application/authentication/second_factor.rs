//! TOTP verification with single-use steps, and recovery codes.
use super::Authentication;
use crate::management::error::{Error, Result};
use crate::management::{
    application::new_id,
    authentication::{AccountSecurity, RecoveryCode, RecoveryCodes},
    domain::account::Account,
    persistence::Tx,
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::time::Instant;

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
pub(crate) async fn accept_totp_step(
    tx: &Tx,
    account: &Account,
    secret: &[u8],
    digits: u32,
    code: &str,
    at: i64,
) -> Result<()> {
    let step = totp_step(secret, code, at, digits).ok_or(Error::AuthenticationFailed)?;
    let factor_id = Sha256::digest(secret).to_vec();
    if tx
        .accept_totp_step(&account.user_id, factor_id, step)
        .await?
    {
        Ok(())
    } else {
        Err(Error::AuthenticationFailed)
    }
}

/// Verify the account's second factor: nothing without MFA, otherwise exactly one TOTP code or
/// unused recovery code. A successful factor is consumed; a wrong TOTP code counts toward the
/// backoff.
pub(crate) async fn verify_second_factor(
    tx: &Tx,
    account: &Account,
    authentication: &Authentication,
    totp: Option<&str>,
    recovery_code: Option<&str>,
    at: i64,
) -> Result<()> {
    match (&account.totp_secret, totp, recovery_code) {
        (None, None, None) => Ok(()),
        (Some(sealed_secret), Some(code), None) => {
            let secret = authentication
                .key
                .unseal(&totp_context(&account.user_id), sealed_secret)?;
            let backoff = &authentication.totp_backoff;
            backoff.check(Instant::now())?;
            let accepted =
                accept_totp_step(tx, account, &secret, account.totp_digits, code, at).await;
            if accepted == Err(Error::AuthenticationFailed) {
                backoff.record_failure(Instant::now());
            }
            accepted
        }
        (Some(_), None, Some(code)) => {
            let hash = authentication.key.keyed_digest(code.as_bytes());
            if tx.consume_recovery_code(account, &hash).await? {
                Ok(())
            } else {
                Err(Error::AuthenticationFailed)
            }
        }
        _ => Err(Error::AuthenticationFailed),
    }
}

/// Replace the account's recovery codes with a new set. Returns the codes once, in clear text.
/// The caller saves the account, which makes the new set current.
pub(crate) async fn issue_recovery_codes(
    tx: &Tx,
    account: &mut Account,
    authentication: &Authentication,
) -> Result<RecoveryCodes> {
    let set_id = new_id();
    account.recovery_set = Some(set_id.clone());
    let mut codes = Vec::new();
    for _ in 0..authentication.policy.recovery_code_count {
        let code = super::token();
        let hash = authentication.key.keyed_digest(code.as_bytes());
        tx.insert_recovery_code(&account.user_id, &set_id, hash)
            .await?;
        codes.push(RecoveryCode {
            code: Some(code),
            used: false,
        });
    }
    Ok(RecoveryCodes {
        security: AccountSecurity {
            totp_enabled: account.totp_secret.is_some(),
            recovery_codes_remaining: codes.len(),
        },
        codes,
    })
}

pub(crate) async fn account_security(tx: &Tx, account: &Account) -> Result<AccountSecurity> {
    Ok(AccountSecurity {
        totp_enabled: account.totp_secret.is_some(),
        recovery_codes_remaining: tx.recovery_codes_remaining(account).await?,
    })
}

/// Password and factor changes invalidate pending proofs: login challenges and TOTP
/// enrollments bound to the previous credential generation stop working. Returns whether a
/// pending TOTP enrollment was cancelled.
pub(crate) async fn cancel_pending_proofs(tx: &Tx, account: &mut Account) -> Result<bool> {
    account.credential_generation += 1;
    tx.cancel_pending_totp_enrollments(&account.user_id).await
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
