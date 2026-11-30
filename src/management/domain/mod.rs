//! Management business rules as plain types and synchronous functions, without I/O. Use cases
//! load what a rule needs in a transaction, decide with these functions, then save and notify.
pub(crate) mod account;
pub(crate) mod installation;
pub(crate) mod route;
pub(crate) mod session;

/// A deletion waits until a route or an installation has been offline this long.
pub(crate) const OFFLINE_BEFORE_DELETION: std::time::Duration = std::time::Duration::from_secs(3);

/// Revoked or expired browser sessions and finished TOTP enrollments stay listed this long after
/// their deadline.
pub(crate) const TOMBSTONE_SECONDS: i64 = 86400;
