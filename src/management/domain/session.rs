//! Browser sessions and the end-user credentials Interconnect `Authenticate` checks.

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
