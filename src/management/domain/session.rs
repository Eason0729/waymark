//! Browser sessions and the end-user credentials Interconnect `Authenticate` checks.
use crate::management::error::{Error, Result};

/// A browser session: the `waymark_session` and `waymark_dashboard` cookies of one sign-in.
#[derive(Clone)]
pub(crate) struct BrowserSession {
    pub id: String,
    pub user_id: String,
    pub token_hash: Vec<u8>,
    pub dashboard_token_hash: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked: bool,
}

impl BrowserSession {
    pub fn is_valid(&self, at: i64) -> bool {
        !self.revoked && self.expires_at > at
    }
}

/// A browser session or OAuth access token matching a presented credential, with its user.
pub(crate) struct ServiceCredential {
    pub name: String,
    pub admin: bool,
    /// The user is enabled and has an account.
    pub enabled: bool,
    pub revoked: bool,
    pub expires_at: i64,
    /// `None` for a browser session.
    pub oauth: Option<OAuthToken>,
}

/// What an OAuth access token adds: the approval it was issued for.
pub(crate) struct OAuthToken {
    /// The service label the approval covers.
    pub label: String,
    pub approval_revoked: bool,
    pub approval_expires_at: Option<i64>,
}

impl ServiceCredential {
    fn is_valid(&self, at: i64) -> bool {
        let approval_valid = self.oauth.as_ref().is_none_or(|oauth| {
            !oauth.approval_revoked && oauth.approval_expires_at.is_none_or(|expiry| expiry > at)
        });
        !self.revoked && self.expires_at > at && approval_valid
    }
}

/// The end user a credential authenticates.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ServiceAuthentication {
    pub name: String,
    pub admin: bool,
    pub expires_at: i64,
    /// The service label of an OAuth access token.
    pub label: Option<String>,
}

/// Authenticate a credential presented to a service. A valid browser session takes precedence
/// over a valid OAuth access token matching the same credential; then its user must be enabled
/// and have an account.
pub(crate) fn authenticate_service(
    credentials: Vec<ServiceCredential>,
    at: i64,
) -> Result<ServiceAuthentication> {
    let credential = credentials
        .into_iter()
        .filter(|credential| credential.is_valid(at))
        .min_by_key(|credential| credential.oauth.is_some())
        .filter(|credential| credential.enabled)
        .ok_or(Error::TokenInvalid)?;
    Ok(ServiceAuthentication {
        name: credential.name,
        admin: credential.admin,
        expires_at: credential.expires_at,
        label: credential.oauth.map(|oauth| oauth.label),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(name: &str, enabled: bool, revoked: bool, expires_at: i64) -> ServiceCredential {
        ServiceCredential {
            name: name.into(),
            admin: false,
            enabled,
            revoked,
            expires_at,
            oauth: None,
        }
    }

    fn oauth(
        name: &str,
        revoked: bool,
        expires_at: i64,
        approval_revoked: bool,
        approval_expires_at: Option<i64>,
    ) -> ServiceCredential {
        ServiceCredential {
            oauth: Some(OAuthToken {
                label: "app".into(),
                approval_revoked,
                approval_expires_at,
            }),
            ..session(name, true, revoked, expires_at)
        }
    }

    fn authenticated(
        name: &str,
        expires_at: i64,
        label: Option<&str>,
    ) -> Result<ServiceAuthentication> {
        Ok(ServiceAuthentication {
            name: name.into(),
            admin: false,
            expires_at,
            label: label.map(Into::into),
        })
    }

    #[test]
    fn browser_session_is_valid_until_revoked_or_expired() {
        let session = |expires_at, revoked| BrowserSession {
            id: "s".into(),
            user_id: "u".into(),
            token_hash: vec![],
            dashboard_token_hash: vec![],
            created_at: 0,
            expires_at,
            revoked,
        };
        assert!(session(11, false).is_valid(10));
        assert!(!session(10, false).is_valid(10));
        assert!(!session(11, true).is_valid(10));
    }

    #[test]
    fn a_valid_session_wins_then_the_user_must_be_enabled() {
        let cases = [
            (vec![], Err(Error::TokenInvalid)),
            (
                vec![session("s", true, false, 11)],
                authenticated("s", 11, None),
            ),
            (
                vec![session("s", true, false, 10)],
                Err(Error::TokenInvalid),
            ),
            (vec![session("s", true, true, 11)], Err(Error::TokenInvalid)),
            (
                vec![session("s", false, false, 11)],
                Err(Error::TokenInvalid),
            ),
            (
                vec![oauth("o", false, 11, false, None)],
                authenticated("o", 11, Some("app")),
            ),
            (
                vec![oauth("o", false, 11, false, Some(11))],
                authenticated("o", 11, Some("app")),
            ),
            (
                vec![oauth("o", false, 11, false, Some(10))],
                Err(Error::TokenInvalid),
            ),
            (
                vec![oauth("o", false, 11, true, None)],
                Err(Error::TokenInvalid),
            ),
            (
                vec![oauth("o", true, 11, false, None)],
                Err(Error::TokenInvalid),
            ),
            (
                vec![oauth("o", false, 10, false, None)],
                Err(Error::TokenInvalid),
            ),
            (
                vec![
                    oauth("o", false, 11, false, None),
                    session("s", true, false, 12),
                ],
                authenticated("s", 12, None),
            ),
            (
                vec![
                    oauth("o", false, 11, false, None),
                    session("s", true, true, 12),
                ],
                authenticated("o", 11, Some("app")),
            ),
            // The session is chosen before its user is checked.
            (
                vec![
                    oauth("o", false, 11, false, None),
                    session("s", false, false, 12),
                ],
                Err(Error::TokenInvalid),
            ),
        ];
        for (index, (credentials, expected)) in cases.into_iter().enumerate() {
            assert_eq!(
                authenticate_service(credentials, 10),
                expected,
                "case {index}"
            );
        }
    }
}
