//! Routes: one DNS label under the zone, served through the tunnel of the installation that owns
//! it. Core serializes route writes (feature map, "Route are idempotent operations").

/// A route as Core stores it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    pub id: String,
    /// `{label}.{zone}`, the DNS record Core manages for the route.
    pub hostname: String,
    pub installation_id: String,
    pub tunnel_id: String,
}
