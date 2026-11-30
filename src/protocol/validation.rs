use std::collections::HashSet;

use crate::protocol::{ErrorCode, OperationError};

fn invalid(reason: &str) -> OperationError {
    OperationError::new(ErrorCode::InvalidArgument, reason)
}

pub fn hostname(host: &str) -> Result<(), OperationError> {
    if host.len() > 253 || host.is_empty() || !host.is_ascii() {
        return Err(invalid("hostname_invalid"));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return Err(invalid("hostname_invalid"));
        }
    }
    Ok(())
}

/// A plain `host[:port]` authority, without user information.
pub fn authority(value: &str) -> Option<http::uri::Authority> {
    if value.contains('@') {
        return None;
    }
    value.parse().ok()
}

/// The authority in a request's `Host` header; `None` when the header is absent. A repeated or
/// malformed header is invalid. Callers check the host and port they accept.
pub fn host_header(
    headers: &http::HeaderMap,
) -> Result<Option<http::uri::Authority>, OperationError> {
    let mut hosts = headers.get_all(http::header::HOST).iter();
    let Some(value) = hosts.next() else {
        return Ok(None);
    };
    if hosts.next().is_some() {
        return Err(invalid("host_ambiguous"));
    }
    value
        .to_str()
        .ok()
        .and_then(authority)
        .map(Some)
        .ok_or_else(|| invalid("host_invalid"))
}

/// A single DNS label: the most specific label of a hostname under the configured zone.
pub fn label(label: &str) -> Result<(), OperationError> {
    if label.contains('.') {
        return Err(invalid("label_invalid"));
    }
    hostname(label).map_err(|_| invalid("label_invalid"))
}

/// Core reserves exactly one label immediately under the configured zone.
pub fn management_hostname(host: &str, zone: &str) -> Result<(), OperationError> {
    hostname(zone)?;
    hostname(host)?;
    match host.split_once('.') {
        Some((_, suffix)) if suffix == zone => Ok(()),
        _ => Err(invalid("hostname_outside_zone")),
    }
}

/// Return a normalized request path for route and policy selection.
pub fn canonical_path(path: &str) -> Result<String, OperationError> {
    if !path.starts_with('/')
        || path.contains("//")
        || path.contains(['?', '#', '\\', ';'])
        || !path.is_ascii()
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(invalid("path_invalid"));
    }
    let bytes = path.as_bytes();
    let mut result = String::with_capacity(path.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            result.push(bytes[index] as char);
            index += 1;
            continue;
        }
        if index + 2 >= bytes.len()
            || !bytes[index + 1].is_ascii_hexdigit()
            || !bytes[index + 2].is_ascii_hexdigit()
        {
            return Err(invalid("path_invalid"));
        }
        let value = u8::from_str_radix(&path[index + 1..index + 3], 16)
            .map_err(|_| invalid("path_invalid"))?;
        if value <= 0x1f
            || value == 0x7f
            || matches!(value, b'/' | b'\\' | b'.' | b'%' | b'?' | b'#' | b';')
        {
            return Err(invalid("path_invalid"));
        }
        if value.is_ascii_alphanumeric() || b"-_~".contains(&value) {
            result.push(value as char);
        } else {
            result.push_str(&format!("%{value:02X}"));
        }
        index += 3;
    }
    if result.split('/').any(|s| s == "." || s == "..") {
        return Err(invalid("path_invalid"));
    }
    Ok(result)
}

pub fn paths(paths: &[String]) -> Result<(), OperationError> {
    if paths.is_empty() {
        return Err(invalid("paths_empty"));
    }
    let mut seen = HashSet::new();
    for path in paths {
        if canonical_path(path)? != *path || !seen.insert(path) {
            return Err(invalid("path_invalid"));
        }
    }
    Ok(())
}

pub fn path_matches(prefix: &str, path: &str) -> bool {
    path == prefix
        || prefix == "/"
        || path
            .strip_prefix(prefix)
            .is_some_and(|tail| prefix.ends_with('/') || tail.starts_with('/'))
}
#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn segment_boundaries_and_encoded_paths() {
        assert!(path_matches("/api", "/api/a"));
        assert!(!path_matches("/api", "/apiculture"));
        assert_eq!(canonical_path("/%61dmin").unwrap(), "/admin");
        for path in [
            "/a/../b",
            "/a%2fb",
            "/%252e",
            "/a//b",
            "/admin;alias",
            "/a%00",
        ] {
            assert!(canonical_path(path).is_err());
        }
        assert!(hostname("*.example.com").is_err());
        assert!(label("app").is_ok());
        for value in ["app.example", "", "-app", "App"] {
            assert!(label(value).is_err());
        }
    }

    #[test]
    fn management_hostname_is_one_label_under_the_configured_zone() {
        assert!(management_hostname("login.sub.example.test", "sub.example.test").is_ok());
        for host in [
            "sub.example.test",
            "a.b.sub.example.test",
            "login.example.test",
        ] {
            assert!(management_hostname(host, "sub.example.test").is_err());
        }
    }

    #[test]
    fn the_host_header_is_one_plain_authority() {
        let headers = |values: &[&str]| {
            let mut headers = http::HeaderMap::new();
            for value in values {
                headers.append(http::header::HOST, value.parse().unwrap());
            }
            headers
        };
        assert_eq!(host_header(&headers(&[])).unwrap(), None);
        let authority = host_header(&headers(&["App.example.test:443"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            (authority.host(), authority.port_u16()),
            ("App.example.test", Some(443))
        );
        let reason = |values: &[&str]| host_header(&headers(values)).unwrap_err().reason;
        assert_eq!(reason(&["a.test", "a.test"]), "host_ambiguous");
        assert_eq!(reason(&["user@a.test"]), "host_invalid");
        assert_eq!(reason(&["a.test/path"]), "host_invalid");
    }
}
