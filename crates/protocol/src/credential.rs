use std::fmt;

/// Installation identification and its opaque Interconnect API client credential.
/// Debug omits the credential.
pub struct InstallationCredential {
    pub client_id: String,
    pub access_token: String,
    pub expires_at: Option<std::time::SystemTime>,
}

impl fmt::Debug for InstallationCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallationCredential")
            .field("client_id", &self.client_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}
