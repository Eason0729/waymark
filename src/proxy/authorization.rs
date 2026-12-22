//! Service authorization stays local to the proxy.
use crate::protocol::User;
use crate::protocol::cookies::SESSION_COOKIE;
use crate::proxy::{
    authentication::{AuthenticationError, CachedAuthentication, Identity},
    cookies::{cookie_pairs, split_cookie},
    forwarding::response,
};
use http::{HeaderMap, StatusCode, header};
use std::sync::Arc;

/// A `waymark.auth` value.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Authorization {
    Public,
    User,
    Admin,
    NamedUser(String),
    OptionalUser,
    OptionalAdmin,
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
            "optional-admin" => Self::OptionalAdmin,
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
impl std::fmt::Display for Authorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Public => f.write_str("public"),
            Self::User => f.write_str("user"),
            Self::Admin => f.write_str("admin"),
            Self::NamedUser(name) => write!(f, "user:{name}"),
            Self::OptionalUser => f.write_str("optional-user"),
            Self::OptionalAdmin => f.write_str("optional-admin"),
            Self::Mcp => f.write_str("mcp"),
            Self::McpAdmin => f.write_str("mcp:admin"),
            Self::McpUser(name) => write!(f, "mcp:user:{name}"),
        }
    }
}
impl TryFrom<String> for Authorization {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<Authorization> for String {
    fn from(authorization: Authorization) -> Self {
        authorization.to_string()
    }
}

/// Why a request or stream is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthorizationError {
    /// An ambiguous or malformed credential.
    Malformed,
    /// A missing, expired or revoked credential.
    Invalid,
    Denied,
    Unavailable,
}
impl std::fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "Ambiguous or malformed credential",
            Self::Invalid => "Authentication expired or revoked",
            Self::Denied => "Access denied",
            Self::Unavailable => "Authentication unavailable",
        })
    }
}
impl std::error::Error for AuthorizationError {}

/// The credential a request presents, after authentication.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Credential<'a> {
    Absent,
    Malformed,
    Invalid,
    Unavailable,
    Authenticated(&'a Identity),
}
impl<'a> From<&'a Result<CachedAuthentication, AuthenticationError>> for Credential<'a> {
    fn from(result: &'a Result<CachedAuthentication, AuthenticationError>) -> Self {
        match result {
            Ok(authentication) => Self::Authenticated(&authentication.identity),
            Err(AuthenticationError::Invalid) => Self::Invalid,
            Err(AuthenticationError::Unavailable) => Self::Unavailable,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision<'a> {
    /// Forward without an identity.
    Anonymous,
    /// Forward under the authenticated identity; `user` is the signed-in user the
    /// application receives.
    Allow {
        user: Option<&'a User>,
    },
    Deny(AuthorizationError),
}

impl Authorization {
    /// Applies the rule to a credential presented for a route of `label`.
    pub(crate) fn decide<'a>(&self, credential: Credential<'a>, label: &str) -> Decision<'a> {
        let identity = match credential {
            _ if *self == Self::Public => return Decision::Anonymous,
            Credential::Malformed => return Decision::Deny(AuthorizationError::Malformed),
            Credential::Unavailable => return Decision::Deny(AuthorizationError::Unavailable),
            Credential::Absent | Credential::Invalid
                if matches!(self, Self::OptionalUser | Self::OptionalAdmin) =>
            {
                return Decision::Anonymous;
            }
            Credential::Absent | Credential::Invalid => {
                return Decision::Deny(AuthorizationError::Invalid);
            }
            Credential::Authenticated(identity) => identity,
        };
        let user = match identity {
            Identity::User(user) => Some(user),
            Identity::Mcp { .. } => None,
        };
        // An MCP token covers only the labels it was approved for.
        let mcp = match identity {
            Identity::Mcp { labels, user } if labels.iter().any(|l| l == label) => {
                Some(user.as_ref())
            }
            _ => None,
        };
        let allowed = match self {
            Self::Public | Self::OptionalUser => true,
            Self::User => user.is_some(),
            Self::Admin | Self::OptionalAdmin => user.is_some_and(|u| u.admin),
            Self::NamedUser(n) => user.is_some_and(|u| u.name == *n),
            Self::Mcp => mcp.is_some(),
            Self::McpAdmin => mcp.flatten().is_some_and(|u| u.admin),
            Self::McpUser(n) => mcp.flatten().is_some_and(|u| u.name == *n),
        };
        if allowed {
            Decision::Allow { user }
        } else if *self == Self::OptionalAdmin {
            Decision::Anonymous
        } else {
            Decision::Deny(AuthorizationError::Denied)
        }
    }

    pub(crate) fn uses_bearer(&self) -> bool {
        matches!(self, Self::Mcp | Self::McpAdmin | Self::McpUser(_))
    }

    /// Reads the bearer token for MCP rules, nothing for public routes, otherwise the SSO
    /// session cookie. `Err` marks an ambiguous or malformed credential.
    pub(crate) fn credential(&self, headers: &HeaderMap) -> Result<Option<Arc<str>>, ()> {
        match self {
            Self::Public => Ok(None),
            _ if self.uses_bearer() => bearer_token(headers),
            _ => session_cookie_token(headers),
        }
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
/// Only a page load can complete the sign-in redirect; other requests get 403, since
/// cookie sign-in has no `WWW-Authenticate` scheme for a 401.
pub(crate) fn denied(
    rule: &Authorization,
    management_hostname: &str,
    hostname: &str,
    path: &str,
    request_uri: &http::Uri,
    page_load: bool,
    error: AuthorizationError,
) -> http::Response<axum::body::Body> {
    let mut response = match error {
        AuthorizationError::Malformed => {
            response(StatusCode::BAD_REQUEST, "Ambiguous or malformed credential")
        }
        AuthorizationError::Unavailable => response(
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication unavailable",
        ),
        AuthorizationError::Denied => response(StatusCode::FORBIDDEN, "Access denied"),
        AuthorizationError::Invalid if rule.uses_bearer() => bearer_challenge(hostname, path),
        AuthorizationError::Invalid if page_load => {
            login_redirect(management_hostname, hostname, request_uri)
        }
        AuthorizationError::Invalid => response(StatusCode::FORBIDDEN, "Sign in required"),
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

#[allow(clippy::too_many_lines)]
#[cfg(test)]
mod tests {
    use super::*;
    use AuthorizationError::{Denied, Invalid, Malformed, Unavailable};

    fn user(name: &str, admin: bool) -> User {
        User {
            name: name.into(),
            admin,
        }
    }
    fn allow(identity: &Identity) -> Decision<'_> {
        match identity {
            Identity::User(user) => Decision::Allow { user: Some(user) },
            Identity::Mcp { .. } => Decision::Allow { user: None },
        }
    }
    fn mcp(label: &str, user: Option<User>) -> Identity {
        Identity::Mcp {
            labels: vec![label.into()],
            user,
        }
    }

    /// One row per `waymark.auth` value of the feature map.
    #[test]
    fn decide_applies_every_waymark_auth_value() {
        let alice = Identity::User(user("alice", false));
        let root = Identity::User(user("root", true));
        let bob = Identity::User(user("bob", false));
        let token = mcp("app", None);
        let alice_token = mcp("app", Some(user("alice", false)));
        let root_token = mcp("app", Some(user("root", true)));
        let bob_token = mcp("app", Some(user("bob", false)));
        let other_label = mcp("other", Some(user("root", true)));
        let named = |name: &str| Authorization::NamedUser(name.into());
        let mcp_named = |name: &str| Authorization::McpUser(name.into());
        use Credential::{Absent, Authenticated as As};
        let rows: Vec<(Authorization, Credential, Decision)> = vec![
            // public: forward without Waymark authentication.
            (Authorization::Public, Absent, Decision::Anonymous),
            (
                Authorization::Public,
                Credential::Malformed,
                Decision::Anonymous,
            ),
            (
                Authorization::Public,
                Credential::Unavailable,
                Decision::Anonymous,
            ),
            (Authorization::Public, As(&root), Decision::Anonymous),
            // user: an authenticated enabled user.
            (Authorization::User, As(&alice), allow(&alice)),
            (Authorization::User, Absent, Decision::Deny(Invalid)),
            (
                Authorization::User,
                Credential::Invalid,
                Decision::Deny(Invalid),
            ),
            (
                Authorization::User,
                Credential::Malformed,
                Decision::Deny(Malformed),
            ),
            (
                Authorization::User,
                Credential::Unavailable,
                Decision::Deny(Unavailable),
            ),
            (Authorization::User, As(&root_token), Decision::Deny(Denied)),
            // admin: that user is an administrator.
            (Authorization::Admin, As(&root), allow(&root)),
            (Authorization::Admin, As(&alice), Decision::Deny(Denied)),
            (Authorization::Admin, Absent, Decision::Deny(Invalid)),
            // user:<name>: the named user; administrator status does not override it.
            (named("bob"), As(&bob), allow(&bob)),
            (named("bob"), As(&root), Decision::Deny(Denied)),
            (named("bob"), As(&bob_token), Decision::Deny(Denied)),
            (named("bob"), Credential::Invalid, Decision::Deny(Invalid)),
            // optional-user: absent or invalid credentials permit anonymous access.
            (Authorization::OptionalUser, As(&alice), allow(&alice)),
            (Authorization::OptionalUser, Absent, Decision::Anonymous),
            (
                Authorization::OptionalUser,
                Credential::Invalid,
                Decision::Anonymous,
            ),
            (
                Authorization::OptionalUser,
                Credential::Malformed,
                Decision::Deny(Malformed),
            ),
            (
                Authorization::OptionalUser,
                Credential::Unavailable,
                Decision::Deny(Unavailable),
            ),
            // optional-admin: anyone but a signed-in administrator is anonymous.
            (Authorization::OptionalAdmin, As(&root), allow(&root)),
            (
                Authorization::OptionalAdmin,
                As(&alice),
                Decision::Anonymous,
            ),
            (
                Authorization::OptionalAdmin,
                As(&root_token),
                Decision::Anonymous,
            ),
            (Authorization::OptionalAdmin, Absent, Decision::Anonymous),
            (
                Authorization::OptionalAdmin,
                Credential::Invalid,
                Decision::Anonymous,
            ),
            (
                Authorization::OptionalAdmin,
                Credential::Malformed,
                Decision::Deny(Malformed),
            ),
            (
                Authorization::OptionalAdmin,
                Credential::Unavailable,
                Decision::Deny(Unavailable),
            ),
            // mcp: an MCP bearer token covering this service address.
            (Authorization::Mcp, As(&token), allow(&token)),
            (Authorization::Mcp, As(&alice_token), allow(&alice_token)),
            (Authorization::Mcp, As(&other_label), Decision::Deny(Denied)),
            (Authorization::Mcp, As(&root), Decision::Deny(Denied)),
            (Authorization::Mcp, Absent, Decision::Deny(Invalid)),
            (
                Authorization::Mcp,
                Credential::Malformed,
                Decision::Deny(Malformed),
            ),
            (
                Authorization::Mcp,
                Credential::Unavailable,
                Decision::Deny(Unavailable),
            ),
            // mcp:admin: the approving user is also an administrator.
            (Authorization::McpAdmin, As(&root_token), allow(&root_token)),
            (
                Authorization::McpAdmin,
                As(&alice_token),
                Decision::Deny(Denied),
            ),
            (Authorization::McpAdmin, As(&token), Decision::Deny(Denied)),
            (
                Authorization::McpAdmin,
                As(&other_label),
                Decision::Deny(Denied),
            ),
            (Authorization::McpAdmin, As(&root), Decision::Deny(Denied)),
            // mcp:user:<name>: the approving user also matches the name.
            (mcp_named("bob"), As(&bob_token), allow(&bob_token)),
            (mcp_named("bob"), As(&root_token), Decision::Deny(Denied)),
            (mcp_named("bob"), As(&token), Decision::Deny(Denied)),
            (mcp_named("bob"), As(&bob), Decision::Deny(Denied)),
            (
                mcp_named("bob"),
                Credential::Invalid,
                Decision::Deny(Invalid),
            ),
        ];
        for (rule, credential, expected) in rows {
            assert_eq!(
                rule.decide(credential, "app"),
                expected,
                "{rule} {credential:?}"
            );
        }
    }

    #[test]
    fn text_format_round_trips_and_rejects_empty_names() {
        for text in [
            "public",
            "user",
            "admin",
            "user:bob",
            "optional-user",
            "optional-admin",
            "mcp",
            "mcp:admin",
            "mcp:user:bob",
        ] {
            let rule: Authorization = text.parse().unwrap();
            assert_eq!(rule.to_string(), text);
            let json = serde_json::to_string(&rule).unwrap();
            assert_eq!(json, format!("\"{text}\""));
            assert_eq!(serde_json::from_str::<Authorization>(&json).unwrap(), rule);
        }
        for text in ["", "user:", "mcp:user:", "Public", "\"NamedUser\""] {
            assert!(text.parse::<Authorization>().is_err(), "{text}");
        }
        for json in [r#""user:""#, r#"{"NamedUser":""}"#, r#""Public""#] {
            assert!(
                serde_json::from_str::<Authorization>(json).is_err(),
                "{json}"
            );
        }
    }
}
