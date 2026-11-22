use std::time::Duration;
use tokio::time::Instant;

/// Retry timing is local scheduling; the unfinished operation remains durable in SQLite.
/// Restart retries immediately and observes Cloudflare state before repeating a write.
pub(super) struct Retry {
    pub next: Instant,
    attempts: u32,
}

impl Retry {
    pub fn failed(previous: Option<&Self>) -> Self {
        let attempts = previous.map_or(0, |retry| retry.attempts.saturating_add(1));
        Self {
            next: Instant::now() + Duration::from_secs(1 << attempts.min(6)),
            attempts,
        }
    }
}
