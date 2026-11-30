//! Routes: one DNS label under the zone, served through the tunnel of the installation that owns
//! it. Core serializes route writes (feature map, "Route are idempotent operations").
use crate::management::error::{Error, Result};

/// A route as Core stores it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    pub id: String,
    /// `{label}.{zone}`, the DNS record Core manages for the route.
    pub hostname: String,
    pub installation_id: String,
    pub tunnel_id: String,
}

/// What adding a route does to the route that already has its hostname.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Claim {
    /// No route has the hostname.
    Add,
    /// The requester already owns it.
    Unchanged,
    /// Core takes the route over from another installation.
    TakeOver,
}

/// Decide an installation's request to add a route for a hostname:
/// - the same installation adding its label again changes nothing;
/// - Core's own label is kept against every other installation;
/// - Core takes over another installation's label;
/// - otherwise the first installation keeps it.
pub(crate) fn claim(
    existing: Option<&Route>,
    requester: &str,
    core_installation: Option<&str>,
) -> Result<Claim> {
    let Some(existing) = existing else {
        return Ok(Claim::Add);
    };
    if existing.installation_id == requester {
        Ok(Claim::Unchanged)
    } else if core_installation == Some(requester) {
        Ok(Claim::TakeOver)
    } else if core_installation == Some(existing.installation_id.as_str()) {
        Err(Error::LabelUsedByCore)
    } else {
        Err(Error::LabelUsed)
    }
}

/// Whether saving `route` over `previous` must publish its DNS record: the route is new or
/// moved to another tunnel.
pub(crate) fn publishes_dns(previous: Option<&Route>, route: &Route) -> bool {
    previous.is_none_or(|previous| previous.tunnel_id != route.tunnel_id)
}

/// What queued DNS work does once Cloudflare is reachable.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DnsAction {
    Publish,
    Remove,
    /// The route changed after the work was queued; later work corrects the record.
    Skip,
}

/// DNS work follows the route as it is now: publish only while the hostname's route still uses
/// the work's tunnel, and remove only while the hostname has no route.
pub(crate) fn dns_action(delete: bool, tunnel_id: &str, current_tunnel: Option<&str>) -> DnsAction {
    match (delete, current_tunnel) {
        (true, None) => DnsAction::Remove,
        (false, Some(current)) if current == tunnel_id => DnsAction::Publish,
        _ => DnsAction::Skip,
    }
}

/// An administrator deletes a route only while its installation does not report it, and
/// confirms (`force`) while it was reported recently.
pub(crate) fn check_deletion(active: bool, recently_online: bool, force: bool) -> Result<()> {
    if active {
        Err(Error::RouteActive)
    } else if recently_online && !force {
        Err(Error::RouteRecentlyOnline)
    } else {
        Ok(())
    }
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
    fn claim_follows_the_conflict_rules() {
        let edge = route("edge", "t1");
        let core = route("core", "t0");
        let cases = [
            (None, "edge", Some("core"), Ok(Claim::Add)),
            (None, "edge", None, Ok(Claim::Add)),
            (Some(&edge), "edge", Some("core"), Ok(Claim::Unchanged)),
            (Some(&core), "core", Some("core"), Ok(Claim::Unchanged)),
            (Some(&edge), "core", Some("core"), Ok(Claim::TakeOver)),
            (Some(&edge), "other", Some("core"), Err(Error::LabelUsed)),
            (Some(&edge), "other", None, Err(Error::LabelUsed)),
            (
                Some(&core),
                "edge",
                Some("core"),
                Err(Error::LabelUsedByCore),
            ),
        ];
        for (existing, requester, core_installation, expected) in cases {
            assert_eq!(
                claim(existing, requester, core_installation),
                expected,
                "{requester} over {:?}",
                existing.map(|r| &r.installation_id)
            );
        }
    }

    #[test]
    fn dns_is_published_for_a_new_or_moved_route() {
        let current = route("edge", "t1");
        assert!(publishes_dns(None, &current));
        assert!(!publishes_dns(Some(&current), &current));
        assert!(publishes_dns(Some(&route("core", "t0")), &current));
    }

    #[test]
    fn dns_work_follows_the_current_route() {
        let cases = [
            (false, Some("t1"), DnsAction::Publish),
            (false, Some("t2"), DnsAction::Skip),
            (false, None, DnsAction::Skip),
            (true, None, DnsAction::Remove),
            (true, Some("t1"), DnsAction::Skip),
            (true, Some("t2"), DnsAction::Skip),
        ];
        for (delete, current, expected) in cases {
            assert_eq!(
                dns_action(delete, "t1", current),
                expected,
                "delete {delete}, current {current:?}"
            );
        }
    }

    #[test]
    fn deletion_requires_an_inactive_route_and_confirmation_while_recently_online() {
        let cases = [
            (true, true, true, Err(Error::RouteActive)),
            (true, false, false, Err(Error::RouteActive)),
            (false, true, false, Err(Error::RouteRecentlyOnline)),
            (false, true, true, Ok(())),
            (false, false, false, Ok(())),
        ];
        for (active, recently_online, force, expected) in cases {
            assert_eq!(
                check_deletion(active, recently_online, force),
                expected,
                "active {active}, recently online {recently_online}, force {force}"
            );
        }
    }
}
