//! Cookie names that Core owns, read from raw header bytes.
//! Browsers send cookie values as bytes that need not be ASCII, so nothing here goes through
//! `HeaderValue::to_str`.
use http::{HeaderMap, header};

/// The zone-wide sign-in cookie that proxies authenticate through Interconnect.
pub(crate) const SESSION_COOKIE: &str = "waymark_session";

/// Every cookie Core sets. An application cookie with one of these names would replace or
/// duplicate Core's. Core defines them in `waymark-management`'s `http` module.
const WAYMARK_COOKIE_NAMES: [&str; 3] = [
    SESSION_COOKIE,
    "waymark_dashboard",
    "waymark_login_challenge",
];

/// Non-empty `name=value` pairs of every `Cookie` header, trimmed of spaces and tabs.
pub(crate) fn cookie_pairs(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|b| *b == b';'))
        .map(<[u8]>::trim_ascii)
        .filter(|pair| !pair.is_empty())
}

/// Split one pair as a browser does: the name is the bytes before the first `=`, trimmed of
/// spaces and tabs. A pair without `=` is a value with an empty name.
pub(crate) fn split_cookie(pair: &[u8]) -> (&[u8], &[u8]) {
    match pair.iter().position(|b| *b == b'=') {
        Some(at) => (pair[..at].trim_ascii(), &pair[at + 1..]),
        None => (&[], pair),
    }
}

/// Whether an application cookie named `name` conflicts with a cookie Core sets.
pub(crate) fn is_waymark_cookie(name: &[u8]) -> bool {
    WAYMARK_COOKIE_NAMES
        .iter()
        .any(|waymark| waymark.as_bytes() == name)
}
