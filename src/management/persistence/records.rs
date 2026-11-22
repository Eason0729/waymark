#[derive(Clone, Debug)]
pub(crate) struct Installation {
    pub id: String,
    pub display_name: String,
    pub approved_at: Option<std::time::SystemTime>,
    pub revoked: bool,
}
/// A route: one DNS label under the zone, owned by the installation that added it first.
#[derive(Clone)]
pub(crate) struct RouteRecord {
    pub id: String,
    /// `{label}.{zone}`, the DNS record Core manages for the route.
    pub hostname: String,
    pub installation_id: String,
    pub tunnel_id: String,
}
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
