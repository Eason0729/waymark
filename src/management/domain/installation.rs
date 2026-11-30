//! Installations: approval, confirmation, refresh, access tokens and deletion.

/// An approved installation.
#[derive(Clone, Debug)]
pub(crate) struct Installation {
    pub id: String,
    pub display_name: String,
    pub approved_at: Option<std::time::SystemTime>,
    pub revoked: bool,
}
