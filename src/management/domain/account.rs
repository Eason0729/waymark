//! Accounts: dashboard access, administrators and TOTP enrollment.
use crate::management::error::{Error, Result};

/// A user and its credentials.
#[derive(Clone)]
pub(crate) struct Account {
    pub user_id: String,
    pub name: String,
    pub admin: bool,
    pub enabled: bool,
    pub password_hash: String,
    pub revision: i64,
    /// Incremented when the password or factors change; pending proofs bound to an older
    /// generation (login challenges, TOTP enrollments) stop working.
    pub credential_generation: i64,
    pub totp_secret: Option<Vec<u8>>,
    /// Code length of the confirmed TOTP factor: 6 or 8.
    pub totp_digits: u32,
    pub recovery_set: Option<String>,
}

impl Account {
    fn is_enabled_administrator(&self) -> bool {
        self.enabled && self.admin
    }
}

/// Refuse a change that leaves no enabled administrator. `accounts` are all accounts before the
/// change; `changed` is the account `user_id` after it, `None` when it is deleted.
pub(crate) fn check_keeps_an_administrator(
    accounts: &[Account],
    user_id: &str,
    changed: Option<&Account>,
) -> Result<()> {
    let others = accounts
        .iter()
        .filter(|account| account.user_id != user_id)
        .any(Account::is_enabled_administrator);
    let was = accounts
        .iter()
        .any(|account| account.user_id == user_id && account.is_enabled_administrator());
    let stays = changed.is_some_and(Account::is_enabled_administrator);
    if was && !stays && !others {
        return Err(Error::LastEnabledAdministrator);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrollmentState {
    Pending,
    Confirmed,
    Cancelled,
}

/// A TOTP enrollment. It is pending until it is confirmed or cancelled.
pub(crate) struct TotpEnrollment {
    pub id: String,
    pub user_id: String,
    /// The sealed secret.
    pub secret: Vec<u8>,
    pub digits: u32,
    pub credential_generation: i64,
    pub expires_at: i64,
    pub state: EnrollmentState,
}

impl TotpEnrollment {
    /// The account confirms an unexpired pending enrollment it started with its current
    /// credentials, while it has no TOTP.
    pub fn check_confirmable(&self, account: &Account, at: i64) -> Result<()> {
        let confirmable = self.state == EnrollmentState::Pending
            && self.expires_at > at
            && self.credential_generation == account.credential_generation
            && account.totp_secret.is_none();
        confirmable
            .then_some(())
            .ok_or(Error::EnrollmentUnavailable)
    }

    /// Any enrollment but a confirmed one can be cancelled.
    pub fn check_cancellable(&self) -> Result<()> {
        if self.state == EnrollmentState::Confirmed {
            return Err(Error::EnrollmentUnavailable);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(user_id: &str, admin: bool, enabled: bool) -> Account {
        Account {
            user_id: user_id.into(),
            name: user_id.into(),
            admin,
            enabled,
            password_hash: String::new(),
            revision: 1,
            credential_generation: 1,
            totp_secret: None,
            totp_digits: 6,
            recovery_set: None,
        }
    }

    #[test]
    fn the_last_enabled_administrator_stays() {
        let admin = account("admin", true, true);
        let other = account("other", true, true);
        let disabled = account("disabled", true, false);
        let user = account("user", false, true);
        let (demoted, disabled_admin) =
            (account("admin", false, true), account("admin", true, false));
        let last = Err(Error::LastEnabledAdministrator);
        let cases = [
            (vec![admin.clone(), user.clone()], "admin", None, last),
            (
                vec![admin.clone(), disabled.clone()],
                "admin",
                Some(&demoted),
                last,
            ),
            (vec![admin.clone()], "admin", Some(&disabled_admin), last),
            (vec![admin.clone()], "admin", Some(&admin), Ok(())),
            (vec![admin.clone(), other], "admin", None, Ok(())),
            (vec![admin.clone(), user], "user", None, Ok(())),
            (vec![admin.clone(), disabled], "disabled", None, Ok(())),
        ];
        for (index, (accounts, user_id, changed, expected)) in cases.into_iter().enumerate() {
            let result = check_keeps_an_administrator(&accounts, user_id, changed);
            assert_eq!(result, expected, "case {index}");
        }
    }

    #[test]
    fn only_a_current_pending_enrollment_is_confirmable() {
        let enrollment = |state, expires_at, credential_generation| TotpEnrollment {
            id: "enrollment".into(),
            user_id: "a".into(),
            secret: vec![],
            digits: 6,
            credential_generation,
            expires_at,
            state,
        };
        let mut with_totp = account("a", false, true);
        with_totp.totp_secret = Some(vec![1]);
        let plain = account("a", false, true);
        use EnrollmentState::*;
        let cases = [
            (enrollment(Pending, 11, 1), &plain, Ok(())),
            (
                enrollment(Pending, 10, 1),
                &plain,
                Err(Error::EnrollmentUnavailable),
            ),
            (
                enrollment(Pending, 11, 0),
                &plain,
                Err(Error::EnrollmentUnavailable),
            ),
            (
                enrollment(Pending, 11, 1),
                &with_totp,
                Err(Error::EnrollmentUnavailable),
            ),
            (
                enrollment(Confirmed, 11, 1),
                &plain,
                Err(Error::EnrollmentUnavailable),
            ),
            (
                enrollment(Cancelled, 11, 1),
                &plain,
                Err(Error::EnrollmentUnavailable),
            ),
        ];
        for (index, (enrollment, account, expected)) in cases.into_iter().enumerate() {
            assert_eq!(
                enrollment.check_confirmable(account, 10),
                expected,
                "case {index}"
            );
        }
        assert_eq!(enrollment(Pending, 0, 0).check_cancellable(), Ok(()));
        assert_eq!(enrollment(Cancelled, 0, 0).check_cancellable(), Ok(()));
        assert_eq!(
            enrollment(Confirmed, 0, 0).check_cancellable(),
            Err(Error::EnrollmentUnavailable)
        );
    }
}
