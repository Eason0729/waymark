//! Management business rules as plain types and synchronous functions, without I/O. Use cases
//! load what a rule needs in a transaction, decide with these functions, then save and notify.
pub(crate) mod account;
pub(crate) mod installation;
pub(crate) mod route;

/// A deletion waits until a route or an installation has been offline this long.
pub(crate) const OFFLINE_BEFORE_DELETION: std::time::Duration = std::time::Duration::from_secs(3);
