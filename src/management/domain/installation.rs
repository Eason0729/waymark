//! Installations: approval, confirmation, refresh, access tokens and deletion.
use crate::management::error::{Error, Result};

/// Access tokens last one week.
pub(crate) const ACCESS_TOKEN_SECONDS: i64 = 7 * 86400;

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

pub(crate) fn check_request_id(request_id: &str) -> Result<()> {
    if request_id.is_empty() || request_id.len() > 200 {
        return Err(Error::RequestIdInvalid);
    }
    Ok(())
}

/// Refresh rotates the installation's current refresh token, unless the installation is revoked
/// or the request ID is the one of the refresh that issued that token.
pub(crate) fn check_rotation(
    installation: &Installation,
    latest_request_id: Option<&str>,
    request_id: &str,
) -> Result<()> {
    if installation.revoked {
        Err(Error::RefreshTokenInvalid)
    } else if latest_request_id == Some(request_id) {
        Err(Error::RequestIdReused)
    } else {
        Ok(())
    }
}

/// A retry of the refresh `rotated_by`, with the refresh token it rotated, gets its cached
/// response while the installation exists and is not revoked.
pub(crate) fn check_replay(
    installation: Option<&Installation>,
    rotated_by: &str,
    request_id: &str,
) -> Result<()> {
    if rotated_by == request_id && installation.is_some_and(|i| !i.revoked) {
        Ok(())
    } else {
        Err(Error::RefreshTokenInvalid)
    }
}

/// What an installation deletion depends on.
#[derive(Clone, Copy, Default)]
pub(crate) struct Deletion {
    pub installed: bool,
    /// An unexpired installation request has the ID.
    pub requested: bool,
    pub used_by_core: bool,
    pub connected: bool,
    pub has_routes: bool,
    pub recently_connected: bool,
    /// The administrator confirmed deleting a recently connected installation.
    pub force: bool,
}

/// An administrator deletes an installation that is disconnected and has no routes, and
/// confirms (`force`) while it was connected recently. Core's own installation stays.
pub(crate) fn check_deletion(deletion: Deletion) -> Result<()> {
    let refusal = if !deletion.installed && deletion.requested {
        Error::InstallationNotInstalled
    } else if !deletion.installed {
        Error::InstallationUnknown
    } else if deletion.used_by_core {
        Error::InstallationUsedByCore
    } else if deletion.connected {
        Error::InstallationConnected
    } else if deletion.has_routes {
        Error::InstallationHasRoutes
    } else if deletion.recently_connected && !deletion.force {
        Error::InstallationRecentlyConnected
    } else {
        return Ok(());
    };
    Err(refusal)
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

    #[test]
    fn refresh_rotates_the_current_token_and_replays_the_latest_refresh() {
        let installation = |revoked| Installation {
            id: "id".into(),
            display_name: "edge".into(),
            approved_at: None,
            revoked,
        };
        let (active, revoked) = (installation(false), installation(true));
        let rotations = [
            (&active, None, Ok(())),
            (&active, Some("previous"), Ok(())),
            (&active, Some("request"), Err(Error::RequestIdReused)),
            (&revoked, None, Err(Error::RefreshTokenInvalid)),
        ];
        for (index, (installation, latest, expected)) in rotations.into_iter().enumerate() {
            assert_eq!(
                check_rotation(installation, latest, "request"),
                expected,
                "rotation {index}"
            );
        }
        let replays = [
            (Some(&active), "request", Ok(())),
            (Some(&active), "other", Err(Error::RefreshTokenInvalid)),
            (Some(&revoked), "request", Err(Error::RefreshTokenInvalid)),
            (None, "request", Err(Error::RefreshTokenInvalid)),
        ];
        for (index, (installation, rotated_by, expected)) in replays.into_iter().enumerate() {
            assert_eq!(
                check_replay(installation, rotated_by, "request"),
                expected,
                "replay {index}"
            );
        }
    }

    #[test]
    fn request_ids_are_bounded() {
        assert_eq!(check_request_id(""), Err(Error::RequestIdInvalid));
        assert_eq!(
            check_request_id(&"r".repeat(201)),
            Err(Error::RequestIdInvalid)
        );
        assert_eq!(check_request_id(&"r".repeat(200)), Ok(()));
    }

    #[test]
    fn deletion_refuses_in_order() {
        let installed = Deletion {
            installed: true,
            ..Deletion::default()
        };
        let cases = [
            (Deletion::default(), Err(Error::InstallationUnknown)),
            (
                Deletion {
                    requested: true,
                    ..Deletion::default()
                },
                Err(Error::InstallationNotInstalled),
            ),
            (
                Deletion {
                    used_by_core: true,
                    connected: true,
                    ..installed
                },
                Err(Error::InstallationUsedByCore),
            ),
            (
                Deletion {
                    connected: true,
                    has_routes: true,
                    force: true,
                    ..installed
                },
                Err(Error::InstallationConnected),
            ),
            (
                Deletion {
                    has_routes: true,
                    recently_connected: true,
                    ..installed
                },
                Err(Error::InstallationHasRoutes),
            ),
            (
                Deletion {
                    recently_connected: true,
                    ..installed
                },
                Err(Error::InstallationRecentlyConnected),
            ),
            (
                Deletion {
                    recently_connected: true,
                    force: true,
                    ..installed
                },
                Ok(()),
            ),
            (installed, Ok(())),
        ];
        for (index, (deletion, expected)) in cases.into_iter().enumerate() {
            assert_eq!(check_deletion(deletion), expected, "case {index}");
        }
    }
}
