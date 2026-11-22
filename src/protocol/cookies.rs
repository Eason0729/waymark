//! Names of the cookies Core sets. Proxies strip them from application traffic.

/// The zone-wide login cookie that proxies authenticate through Interconnect.
pub const SESSION_COOKIE: &str = "waymark_session";
/// The dashboard credential, scoped to the management hostname.
pub const DASHBOARD_COOKIE: &str = "waymark_dashboard";
/// The pending login challenge, scoped to the management hostname.
pub const LOGIN_CHALLENGE_COOKIE: &str = "waymark_login_challenge";
