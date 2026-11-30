use std::{collections::BTreeMap, future::Future, time::Duration};
use tokio::time::Instant;

use super::REQUEST_TIMEOUT;
use crate::management::{
    Kind,
    error::{Error, Result},
};

/// Retry timing is local scheduling; the unfinished operation remains durable in SQLite.
/// Restart retries immediately and observes Cloudflare state before repeating a write.
pub(super) struct Retry {
    next: Instant,
    attempts: u32,
}

impl Retry {
    fn failed(previous: Option<&Self>) -> Self {
        let attempts = previous.map_or(0, |retry| retry.attempts.saturating_add(1));
        Self {
            next: Instant::now() + Duration::from_secs(1 << attempts.min(6)),
            attempts,
        }
    }
}

/// Whether `key` failed and its backoff has not elapsed.
pub(super) fn waiting<K: Ord>(retries: &BTreeMap<K, Retry>, key: &K) -> bool {
    retries.get(key).is_some_and(|r| r.next > Instant::now())
}

/// Run `work` for `key` within `REQUEST_TIMEOUT`. Success clears the key's backoff. Any other
/// failure delays the key's next attempt and is returned inside `Ok` for the caller to log; an
/// internal error stops the Cloudflare runner.
pub(super) async fn attempt<K: Ord>(
    retries: &mut BTreeMap<K, Retry>,
    key: K,
    work: impl Future<Output = Result<()>>,
) -> Result<Result<()>> {
    let outcome = tokio::time::timeout(REQUEST_TIMEOUT, work)
        .await
        .unwrap_or(Err(Error::CloudflareTimeout));
    match outcome {
        Ok(()) => {
            retries.remove(&key);
            Ok(Ok(()))
        }
        Err(e) if e.kind() == Kind::Internal => Err(e),
        Err(e) => {
            let retry = Retry::failed(retries.get(&key));
            retries.insert(key, retry);
            Ok(Err(e))
        }
    }
}
