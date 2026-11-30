//! Dashboard authorization: the one check every dashboard use case makes in the transaction it
//! acts in.
use super::authentication::digest;
pub(crate) use crate::management::domain::account::Role;
use crate::management::{
    domain::account::{self, Account},
    error::Result,
    persistence::Tx,
};

/// The enabled account that owns a valid `waymark_dashboard` token and has `role`. The
/// zone-wide `waymark_session` token reaches every proxy, so it never authenticates the
/// dashboard.
pub(crate) async fn authorize(
    tx: &Tx,
    dashboard_token: &str,
    at: i64,
    role: Role,
) -> Result<Account> {
    let session = tx
        .browser_session_by_dashboard_token(&digest(dashboard_token))
        .await?;
    let account = match &session {
        Some(session) => tx.account(&session.user_id).await?,
        None => None,
    };
    account::dashboard_actor(session.as_ref(), account, role, at)
}
