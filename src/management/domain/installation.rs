//! Installations: approval, confirmation, refresh, access tokens and deletion.
use crate::management::error::{Error, Result};

/// An approved installation.
#[derive(Clone, Debug)]
pub(crate) struct Installation {
    pub id: String,
    pub display_name: String,
    pub approved_at: Option<std::time::SystemTime>,
    pub revoked: bool,
}

/// An installation's access token is valid until it is revoked or expires. Core's own token
/// does not expire.
pub(crate) fn check_access_token(
    installation: &Installation,
    expires_at: Option<i64>,
    at: i64,
) -> Result<()> {
    if installation.revoked {
        Err(Error::AccessTokenRevoked)
    } else if expires_at.is_some_and(|expiry| expiry <= at) {
        Err(Error::AccessTokenExpired)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_token_is_valid_until_revoked_or_expired() {
        let mut installation = Installation {
            id: "id".into(),
            display_name: "edge".into(),
            approved_at: None,
            revoked: false,
        };
        let cases = [
            (false, None, Ok(())),
            (false, Some(11), Ok(())),
            (false, Some(10), Err(Error::AccessTokenExpired)),
            (true, None, Err(Error::AccessTokenRevoked)),
            (true, Some(9), Err(Error::AccessTokenRevoked)),
        ];
        for (revoked, expires_at, expected) in cases {
            installation.revoked = revoked;
            assert_eq!(
                check_access_token(&installation, expires_at, 10),
                expected,
                "revoked {revoked}, expires at {expires_at:?}"
            );
        }
    }
}
