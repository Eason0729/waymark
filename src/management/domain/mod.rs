//! Management business rules as plain types and synchronous functions, without I/O. Use cases
//! load what a rule needs in a transaction, decide with these functions, then save and notify.
pub(crate) mod installation;
pub(crate) mod route;
