//! Backoff on wrong TOTP codes, shared by all accounts.
use crate::management::error::{Error, Result};
use std::{sync::Mutex, time::Duration};
use tokio::time::Instant;

/// Wrong codes accepted before the first delay.
const FREE_FAILURES: u32 = 10;
const MAXIMUM_DELAY: Duration = Duration::from_secs(300);
/// Time without a wrong code after which the count restarts.
const RESET_AFTER: Duration = Duration::from_secs(3600);

#[derive(Default)]
pub(crate) struct TotpBackoff(Mutex<Failures>);
#[derive(Default)]
struct Failures {
    count: u32,
    last: Option<Instant>,
}

impl TotpBackoff {
    pub(crate) fn check(&self, now: Instant) -> Result<()> {
        let failures = self.0.lock().expect("TOTP backoff");
        let elapsed = failures.last.map_or(Duration::MAX, |last| now - last);
        let wait = delay(failures.count).saturating_sub(elapsed);
        if wait.is_zero() {
            return Ok(());
        }
        Err(Error::TotpLimit {
            retry_after_seconds: wait.as_secs_f64().ceil() as u64,
        })
    }

    pub(crate) fn record_failure(&self, now: Instant) {
        let mut failures = self.0.lock().expect("TOTP backoff");
        if failures.last.is_some_and(|last| now - last >= RESET_AFTER) {
            failures.count = 0;
        }
        failures.count = failures.count.saturating_add(1);
        failures.last = Some(now);
    }
}

/// One second after the first counted failure, doubling up to [`MAXIMUM_DELAY`].
fn delay(failures: u32) -> Duration {
    match failures.saturating_sub(FREE_FAILURES) {
        0 => Duration::ZERO,
        counted => Duration::from_secs(2u64.saturating_pow(counted - 1)).min(MAXIMUM_DELAY),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_double_after_the_free_failures_and_restart_after_a_quiet_hour() {
        let backoff = TotpBackoff::default();
        let mut now = Instant::now();
        for _ in 0..FREE_FAILURES {
            backoff.record_failure(now);
            assert_eq!(backoff.check(now), Ok(()));
        }
        for seconds in [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300] {
            backoff.record_failure(now);
            assert_eq!(
                backoff.check(now),
                Err(Error::TotpLimit {
                    retry_after_seconds: seconds
                })
            );
            now += Duration::from_secs(seconds);
            assert_eq!(backoff.check(now), Ok(()));
        }
        now += RESET_AFTER;
        backoff.record_failure(now);
        assert_eq!(backoff.check(now), Ok(()));
    }
}
