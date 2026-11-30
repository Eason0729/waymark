//! Service authorization stays local to the proxy.
use crate::protocol::User;
use crate::protocol::cookies::SESSION_COOKIE;
use crate::proxy::{
    authentication::Identity,
    cookies::{cookie_pairs, split_cookie},
    forwarding::response,
};
use http::{HeaderMap, StatusCode, header};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Authorization {
    Public,
    User,
    Admin,
    NamedUser(String),
    OptionalUser,
    Mcp,
    McpAdmin,
    McpUser(String),
}
impl std::str::FromStr for Authorization {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "public" => Self::Public,
            "user" => Self::User,
            "admin" => Self::Admin,
            "optional-user" => Self::OptionalUser,
            "mcp" => Self::Mcp,
            "mcp:admin" => Self::McpAdmin,
            _ => {
                if let Some(name) = value.strip_prefix("user:").filter(|s| !s.is_empty()) {
                    Self::NamedUser(name.into())
                } else if let Some(name) = value.strip_prefix("mcp:user:").filter(|s| !s.is_empty())
                {
                    Self::McpUser(name.into())
                } else {
                    return Err("invalid waymark.auth");
                }
            }
        })
    }
}
/// Why a request or stream is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthorizationError {
    Invalid,
    Denied,
    Unavailable,
}
impl std::fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "Authentication expired or revoked",
            Self::Denied => "Access denied",
            Self::Unavailable => "Authentication unavailable",
        })
    }
}
impl std::error::Error for AuthorizationError {}

impl Authorization {
    /// Whether the identity may use a route of `label`.
    pub(crate) fn allows(&self, identity: Option<&Identity>, label: &str) -> bool {
        let user = match identity {
            Some(Identity::User(u)) => Some(u),
            _ => None,
        };
        let mcp = match identity {
            Some(Identity::Mcp { labels, user }) if labels.iter().any(|l| l == label) => {
                Some(user.as_ref())
            }
            _ => None,
        };
        match self {
            Self::Public | Self::OptionalUser => true,
            Self::User => user.is_some(),
            Self::Admin => user.is_some_and(|u| u.admin),
            Self::NamedUser(n) => user.is_some_and(|u| u.name == *n),
            Self::Mcp => mcp.is_some(),
            Self::McpAdmin => mcp.flatten().is_some_and(|u| u.admin),
            Self::McpUser(n) => mcp.flatten().is_some_and(|u| u.name == *n),
        }
    }

    /// The signed-in user a cookie rule forwards to the application; MCP rules forward none.
    pub(crate) fn forwarded_user<'a>(&self, identity: &'a Identity) -> Option<&'a User> {
        if self.uses_bearer() || *self == Self::Public {
            return None;
        }
        match identity {
            Identity::User(u) => Some(u),
            _ => None,
        }
    }

    pub(crate) fn uses_bearer(&self) -> bool {
        matches!(self, Self::Mcp | Self::McpAdmin | Self::McpUser(_))
    }

    /// The public path prefix when none is configured: MCP services commonly serve on `/mcp`.
    pub fn default_path(&self) -> &'static str {
        if self.uses_bearer() { "/mcp" } else { "/" }
    }
}

/// Reads the bearer token for MCP rules, otherwise the SSO session cookie.
/// `Err` marks an ambiguous or malformed credential.
pub(crate) fn token(headers: &HeaderMap, bearer: bool) -> Result<Option<Arc<str>>, ()> {
    if bearer {
        bearer_token(headers)
    } else {
        session_cookie_token(headers)
    }
}

fn bearer_token(headers: &HeaderMap) -> Result<Option<Arc<str>>, ()> {
    let values: Vec<_> = headers.get_all(header::AUTHORIZATION).iter().collect();
    if values.len() > 1 {
        return Err(());
    }
    let Some(value) = values.first() else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| ())?;
    let Some((scheme, token)) = value.split_once(' ') else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Ok(None);
    }
    let token = token.trim_start_matches(' ');
    if token.is_empty() || token.bytes().any(|c| c.is_ascii_whitespace()) {
        return Err(());
    }
    Ok(Some(Arc::from(token)))
}

/// The session token, or `Err` for a duplicate or non-UTF-8 session cookie.
/// Application cookies are not read, so their bytes never reject the request.
fn session_cookie_token(headers: &HeaderMap) -> Result<Option<Arc<str>>, ()> {
    let mut token: Option<Arc<str>> = None;
    for (name, value) in cookie_pairs(headers).map(split_cookie) {
        if name != SESSION_COOKIE.as_bytes() {
            continue;
        }
        let value = std::str::from_utf8(value).map_err(|_| ())?;
        if token.replace(Arc::from(value)).is_some() {
            return Err(());
        }
    }
    Ok(token.filter(|t| !t.is_empty()))
}

pub(crate) fn metadata_path(path: &str) -> String {
    if path == "/" {
        "/.well-known/oauth-protected-resource".into()
    } else {
        format!("/.well-known/oauth-protected-resource{path}")
    }
}

/// Response for a request the route's rule rejected; never cached.
pub(crate) fn denied(
    rule: &Authorization,
    management_hostname: &str,
    hostname: &str,
    path: &str,
    request_uri: &http::Uri,
    error: AuthorizationError,
) -> http::Response<axum::body::Body> {
    let mut response = match error {
        AuthorizationError::Unavailable => response(
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication unavailable",
        ),
        AuthorizationError::Denied => response(StatusCode::FORBIDDEN, "Access denied"),
        AuthorizationError::Invalid if rule.uses_bearer() => bearer_challenge(hostname, path),
        AuthorizationError::Invalid => login_redirect(management_hostname, hostname, request_uri),
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response
}

/// MCP clients discover the authorization server through the RFC 9728 metadata URL.
fn bearer_challenge(hostname: &str, path: &str) -> http::Response<axum::body::Body> {
    let mut response = response(StatusCode::UNAUTHORIZED, "Authentication required");
    let value = format!(
        "Bearer resource_metadata=\"https://{hostname}{}\", scope=\"mcp\"",
        metadata_path(path)
    );
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        value.parse().expect("validated service address"),
    );
    response
}

/// Browsers sign in at Core and return to the original request URL.
fn login_redirect(
    management_hostname: &str,
    hostname: &str,
    request_uri: &http::Uri,
) -> http::Response<axum::body::Body> {
    let return_url = format!(
        "https://{hostname}{}",
        request_uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
    );
    let mut login = url::Url::parse(&format!("https://{management_hostname}/login"))
        .expect("validated Core hostname");
    login
        .query_pairs_mut()
        .append_pair("return_url", &return_url);
    let mut response = response(StatusCode::SEE_OTHER, "Sign in required");
    response
        .headers_mut()
        .insert(header::LOCATION, login.as_str().parse().expect("login URL"));
    response
}
