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

/// Whether saving `route` over `previous` must publish its DNS record: the route is new or
/// moved to another tunnel.
pub(crate) fn publishes_dns(previous: Option<&Route>, route: &Route) -> bool {
    previous.is_none_or(|previous| previous.tunnel_id != route.tunnel_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(installation_id: &str, tunnel_id: &str) -> Route {
        Route {
            id: "route".into(),
            hostname: "app.example.test".into(),
            installation_id: installation_id.into(),
            tunnel_id: tunnel_id.into(),
        }
    }

    #[test]
    fn dns_is_published_for_a_new_or_moved_route() {
        let current = route("edge", "t1");
        assert!(publishes_dns(None, &current));
        assert!(!publishes_dns(Some(&current), &current));
        assert!(publishes_dns(Some(&route("core", "t0")), &current));
    }
}
