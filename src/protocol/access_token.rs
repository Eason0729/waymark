use std::fmt;

/// Installation ID, opaque Interconnect access token and its expiry.
/// Debug omits the access token.
#[derive(Clone)]
pub struct InstallationAccessToken {
    pub installation_id: String,
    pub access_token: String,
    pub expires_at: Option<std::time::SystemTime>,
}

impl fmt::Debug for InstallationAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallationAccessToken")
            .field("installation_id", &self.installation_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}
