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

/// The name an administrator's decision records: approval requires a name, denial has none.
pub(crate) fn decision_name(approve: bool, name: Option<&str>) -> Result<Option<String>> {
    match (approve, name.map(str::trim)) {
        (true, Some(name)) => {
            let valid = !name.is_empty()
                && name.chars().count() <= 200
                && !name.chars().any(char::is_control);
            valid
                .then(|| Some(name.to_owned()))
                .ok_or(Error::InstallationNameInvalid)
        }
        (false, None) => Ok(None),
        _ => Err(Error::InstallationNameInvalid),
    }
}

/// Whether to record an administrator's decision. Repeating the recorded decision succeeds
/// without a change; a different decision fails.
pub(crate) fn decide(
    recorded: Option<(bool, Option<&str>)>,
    approve: bool,
    name: Option<&str>,
) -> Result<bool> {
    match recorded {
        None => Ok(true),
        Some(recorded) if recorded == (approve, name) => Ok(false),
        Some(_) => Err(Error::InstallationDecided),
    }
}

/// What confirming an installation request returns.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Confirmation<'a> {
    /// Not decided yet.
    Pending,
    /// Return the sealed confirmation issued before.
    Replay(&'a [u8]),
    /// Issue the installation ID and its first refresh token.
    Issue,
}

/// An installation token recovers the same confirmation, unless the installation is revoked.
pub(crate) fn confirmation(
    approved: Option<bool>,
    revoked: bool,
    sealed: Option<&[u8]>,
) -> Result<Confirmation<'_>> {
    if revoked {
        return Err(Error::InstallationRevoked);
    }
    match (approved, sealed) {
        (None, _) => Ok(Confirmation::Pending),
        (Some(false), _) => Err(Error::InstallationDenied),
        (Some(true), Some(sealed)) => Ok(Confirmation::Replay(sealed)),
        (Some(true), None) => Ok(Confirmation::Issue),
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

    #[test]
    fn a_decision_requires_a_valid_name_only_for_approval() {
        let long = "n".repeat(201);
        let cases = [
            (true, Some(" edge "), Ok(Some("edge".to_owned()))),
            (true, Some(""), Err(Error::InstallationNameInvalid)),
            (
                true,
                Some(long.as_str()),
                Err(Error::InstallationNameInvalid),
            ),
            (true, Some("a\nb"), Err(Error::InstallationNameInvalid)),
            (true, None, Err(Error::InstallationNameInvalid)),
            (false, None, Ok(None)),
            (false, Some("edge"), Err(Error::InstallationNameInvalid)),
        ];
        for (approve, name, expected) in cases {
            assert_eq!(decision_name(approve, name), expected, "{approve} {name:?}");
        }
    }

    #[test]
    fn only_the_recorded_decision_may_repeat() {
        let cases = [
            (None, true, Some("edge"), Ok(true)),
            (None, false, None, Ok(true)),
            (Some((true, Some("edge"))), true, Some("edge"), Ok(false)),
            (Some((false, None)), false, None, Ok(false)),
            (
                Some((true, Some("edge"))),
                true,
                Some("other"),
                Err(Error::InstallationDecided),
            ),
            (
                Some((true, Some("edge"))),
                false,
                None,
                Err(Error::InstallationDecided),
            ),
            (
                Some((false, None)),
                true,
                Some("edge"),
                Err(Error::InstallationDecided),
            ),
        ];
        for (recorded, approve, name, expected) in cases {
            assert_eq!(decide(recorded, approve, name), expected, "{recorded:?}");
        }
    }

    #[test]
    fn confirmation_follows_the_decision() {
        let sealed: &[u8] = b"sealed";
        let cases = [
            (None, false, None, Ok(Confirmation::Pending)),
            (Some(false), false, None, Err(Error::InstallationDenied)),
            (Some(true), false, None, Ok(Confirmation::Issue)),
            (
                Some(true),
                false,
                Some(sealed),
                Ok(Confirmation::Replay(sealed)),
            ),
            (
                Some(true),
                true,
                Some(sealed),
                Err(Error::InstallationRevoked),
            ),
            (None, true, None, Err(Error::InstallationRevoked)),
        ];
        for (approved, revoked, confirmation_, expected) in cases {
            assert_eq!(
                confirmation(approved, revoked, confirmation_),
                expected,
                "{approved:?} {revoked} {confirmation_:?}"
            );
        }
    }
}
