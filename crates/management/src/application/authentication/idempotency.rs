//! Idempotency keys for dashboard writes. A completed request stores its sealed result for one
//! day under a key derived from the actor and `request_id`; an identical retry replays it.
use super::Authentication;
use crate::{
    authentication::{AuthError, AuthResult},
    persistence::{Account, AuthenticationSnapshot, IdempotencyRecord},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const RETENTION_SECONDS: i64 = 86400;

pub(crate) fn validate_request_id(request_id: &str) -> AuthResult<()> {
    if request_id.is_empty() || request_id.len() > 200 {
        return Err(AuthError::new(400, "request_id_invalid"));
    }
    Ok(())
}

/// Length-prefix the actor so different (actor, request) pairs cannot share a key.
pub(crate) fn idempotency_key(actor_id: &str, request_id: &str) -> String {
    let input = format!("{}:{actor_id}{request_id}", actor_id.len());
    data_encoding::HEXLOWER.encode(&Sha256::digest(input.as_bytes()))
}

/// A completed request, ready to be remembered for replay.
pub(crate) struct CompletedRequest<'a> {
    pub actor_id: &'a str,
    pub request_id: &'a str,
    pub fingerprint: &'a [u8],
    /// Replay only while this TOTP enrollment is still pending.
    pub enrollment_id: Option<String>,
    /// Replay only while this recovery-code set is still current.
    pub recovery_set: Option<String>,
}

pub(crate) fn remember(
    snapshot: &mut AuthenticationSnapshot,
    authentication: &Authentication,
    completed: CompletedRequest,
    result: &Value,
    at: i64,
) -> AuthResult<()> {
    let id = idempotency_key(completed.actor_id, completed.request_id);
    let encoded = serde_json::to_vec(result).map_err(|_| AuthError::unavailable())?;
    let record = IdempotencyRecord {
        result: authentication.key.seal(&id, &encoded)?,
        id: id.clone(),
        actor_id: completed.actor_id.to_owned(),
        input_hash: completed.fingerprint.to_vec(),
        expires_at: at + RETENTION_SECONDS,
        enrollment_id: completed.enrollment_id,
        recovery_set: completed.recovery_set,
    };
    snapshot.idempotency_records.insert(id, record);
    if snapshot.idempotency_records.len() > authentication.policy.maximum_records {
        return Err(AuthError::new(429, "authentication_limit"));
    }
    Ok(())
}

/// Return the stored result of an identical earlier request, or `None` for a new request.
/// Recovery codes that were used since are redacted from the replayed result.
pub(crate) fn replay(
    snapshot: &AuthenticationSnapshot,
    authentication: &Authentication,
    actor: &Account,
    request_id: &str,
    fingerprint: &[u8],
    at: i64,
) -> AuthResult<Option<Value>> {
    let id = idempotency_key(&actor.user_id, request_id);
    let Some(record) = snapshot
        .idempotency_records
        .get(&id)
        .filter(|record| record.expires_at > at)
    else {
        return Ok(None);
    };
    if !bool::from(record.input_hash.ct_eq(fingerprint)) {
        return Err(AuthError::new(409, "request_id_reused"));
    }
    if !replayable(snapshot, record, actor, at) {
        return Err(AuthError::new(409, "security_result_unavailable"));
    }
    let bytes = authentication.key.unseal(&record.id, &record.result)?;
    let mut result: Value = serde_json::from_slice(&bytes).map_err(|_| AuthError::unavailable())?;
    redact_used_recovery_codes(snapshot, authentication, &mut result)?;
    Ok(Some(result))
}

fn replayable(
    snapshot: &AuthenticationSnapshot,
    record: &IdempotencyRecord,
    actor: &Account,
    at: i64,
) -> bool {
    let enrollment_pending = record.enrollment_id.as_ref().is_none_or(|id| {
        snapshot
            .authentication_enrollments
            .get(id)
            .is_some_and(|enrollment| enrollment.is_pending(at))
    });
    let recovery_set_current =
        record.recovery_set.is_none() || record.recovery_set == actor.recovery_set;
    enrollment_pending && recovery_set_current
}

fn redact_used_recovery_codes(
    snapshot: &AuthenticationSnapshot,
    authentication: &Authentication,
    result: &mut Value,
) -> AuthResult<()> {
    let Some(codes) = result.get_mut("codes").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for code in codes {
        let clear = code["code"].as_str().ok_or_else(AuthError::unavailable)?;
        let hash = authentication.key.keyed_digest(clear.as_bytes());
        let used = snapshot
            .recovery_codes
            .values()
            .any(|record| record.code_hash == hash && record.used);
        if used {
            code.as_object_mut().expect("object").remove("code");
            code["used"] = true.into();
        }
    }
    Ok(())
}
