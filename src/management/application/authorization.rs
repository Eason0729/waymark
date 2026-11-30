//! Dashboard authorization: the one check every dashboard use case makes in the transaction it
//! acts in.
use super::authentication::digest;
use crate::management::{
    domain::account::Account,
    error::{Error, Result},
    persistence::Tx,
};

/// What a dashboard use case requires of its user.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Role {
    #[default]
    User,
    Administrator,
}

/// The enabled account that owns a valid `waymark_dashboard` token and has `role`. The
/// zone-wide `waymark_session` token reaches every proxy, so it never authenticates the
/// dashboard.
pub(crate) async fn authorize(
    tx: &Tx,
    dashboard_token: &str,
    at: i64,
    role: Role,
) -> Result<Account> {
    let account = tx
        .dashboard_account(&digest(dashboard_token), at)
        .await?
        .ok_or(Error::SessionInvalid)?;
    if role == Role::Administrator && !account.admin {
        return Err(Error::AdministratorRequired);
    }
    Ok(account)
}
