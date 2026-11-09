//! Service authorization stays local to the proxy.
use waymark_protocol::{Authentication, authentication::Identity};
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
impl Authorization {
    pub fn allows(&self, authentication: Option<&Authentication>, address: &str) -> bool {
        let identity = authentication.and_then(|a| a.identity.as_ref());
        let user = match identity {
            Some(Identity::User(u)) => Some(u),
            _ => None,
        };
        let agent = match identity {
            Some(Identity::Agent(a)) if a.service_addresses.iter().any(|s| s == address) => Some(a),
            _ => None,
        };
        match self {
            Self::Public | Self::OptionalUser => true,
            Self::User => user.is_some(),
            Self::Admin => user.is_some_and(|u| u.admin),
            Self::NamedUser(n) => user.is_some_and(|u| u.name == *n),
            Self::Mcp => agent.is_some(),
            Self::McpAdmin => agent.and_then(|a| a.user.as_ref()).is_some_and(|u| u.admin),
            Self::McpUser(n) => agent
                .and_then(|a| a.user.as_ref())
                .is_some_and(|u| u.name == *n),
        }
    }
}

impl Authorization {
    pub(crate) fn uses_bearer(&self) -> bool {
        matches!(self, Self::Mcp | Self::McpAdmin | Self::McpUser(_))
    }
}

pub(crate) fn token(headers: &http::HeaderMap, bearer: bool) -> Result<Option<Arc<str>>, ()> {
    if bearer {
        let values: Vec<_> = headers
            .get_all(http::header::AUTHORIZATION)
            .iter()
            .collect();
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
        return Ok(Some(Arc::from(token)));
    }
    let mut token = None;
    for cookie in headers.get_all(http::header::COOKIE) {
        for part in cookie.to_str().map_err(|_| ())?.split(';') {
            if let Some((name, value)) = part.trim().split_once('=')
                && name == "waymark_session"
            {
                if token.is_some() {
                    return Err(());
                }
                token = Some(Arc::from(value));
            }
        }
    }
    Ok(token.filter(|t: &Arc<str>| !t.is_empty()))
}

pub(crate) fn metadata_path(path: &str) -> String {
    if path == "/" {
        "/.well-known/oauth-protected-resource".into()
    } else {
        format!("/.well-known/oauth-protected-resource{path}")
    }
}

pub(crate) fn denied(
    rule: &Authorization,
    core_hostname: &str,
    hostname: &str,
    path: &str,
    request_uri: &http::Uri,
    error: crate::streaming::AuthorizationError,
) -> http::Response<axum::body::Body> {
    use crate::{forwarding::response, streaming::AuthorizationError};
    use http::{StatusCode, header};
    let mut response = match error {
        AuthorizationError::Unavailable => response(
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication unavailable",
        ),
        AuthorizationError::Denied => response(StatusCode::FORBIDDEN, "Access denied"),
        AuthorizationError::Invalid if rule.uses_bearer() => {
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
        AuthorizationError::Invalid => {
            let return_url = format!(
                "https://{hostname}{}",
                request_uri
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/")
            );
            let mut login = url::Url::parse(&format!("https://{core_hostname}/login"))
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
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response
}
use std::sync::Arc;
