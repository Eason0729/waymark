/// An installation's Cloudflare tunnel and the connector credential returned by `GetTunnel`.
#[derive(Clone, Debug)]
pub struct AssignedTunnel {
    pub id: String,
    pub token: String,
}
pub(crate) struct CloudflareWork {
    pub id: i64,
    pub hostname: String,
    pub tunnel_id: String,
    pub delete: bool,
}
/// The cached response of an installation's latest refresh.
pub(crate) struct CachedRefreshResponse {
    pub installation_id: String,
    pub request_id: String,
    pub response: Vec<u8>,
}
