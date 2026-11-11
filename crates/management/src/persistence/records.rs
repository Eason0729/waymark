#[derive(Clone, Debug)]
pub(crate) struct Installation {
    pub client_id: String,
    pub display_name: String,
    pub approved_at: Option<std::time::SystemTime>,
    pub revoked: bool,
}
/// A route: one DNS label under the zone, owned by the client that added it first.
#[derive(Clone)]
pub(crate) struct Registration {
    pub id: String,
    /// `{label}.{zone}`, the DNS record Core manages for the route.
    pub hostname: String,
    pub client_id: String,
    pub tunnel_id: String,
}
/// A client's Cloudflare tunnel and the connector credential returned by `GetTunnel`.
#[derive(Clone, Debug)]
pub struct AssignedTunnel {
    pub id: String,
    pub token: String,
}
pub(crate) struct ProviderWork {
    pub id: i64,
    pub hostname: String,
    pub tunnel_id: String,
    pub delete: bool,
}

#[derive(Clone, PartialEq)]
pub(crate) struct InstallationRequest {
    pub id: String,
    pub name: Option<String>,
    pub token_hash: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
    pub approve: Option<bool>,
    pub decided_at: Option<i64>,
    pub refresh_token_hash: Option<Vec<u8>>,
    pub confirmation: Option<Vec<u8>>,
}
