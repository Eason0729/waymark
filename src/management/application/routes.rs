//! Route management for Interconnect installations and route administration from the dashboard.
use super::{
    InterconnectHub, Write,
    authorization::{Role, authorize},
    new_id,
};
use crate::management::{
    Core, RouteDetails,
    domain::route::{self, Claim, Route},
    error::{Error, Result},
};
use crate::protocol::{CallContext, validation};
use tokio::time::Instant;
impl Core {
    /// Add a route for the installation's label; `route::claim` decides conflicts.
    pub(crate) async fn record_route(
        &self,
        context: CallContext,
        input: crate::protocol::Route,
    ) -> Result<()> {
        validation::label(&input.label).map_err(|_| Error::LabelInvalid)?;
        let hostname = format!("{}.{}", input.label, self.0.config.zone);
        if hostname == self.0.config.hostname {
            return Err(Error::LabelReserved);
        }
        {
            let hub = self.0.hub.lock().await;
            let (tx, _) = self.read().await?;
            let installation = self.authenticate_installation(&hub, &tx, &context).await?;
            let core_installation = tx.local_access_token().await?.map(|t| t.installation_id);
            let claim = claim_route(
                &hub,
                &hostname,
                &installation.id,
                core_installation.as_deref(),
            )?;
            if claim == Claim::Unchanged {
                return Ok(());
            }
        }
        // Provisioning calls Cloudflare, so it runs without the hub or a transaction.
        let tunnel = self.provision_tunnel(context.clone()).await?;
        let write = self.write().await?;
        let installation = self
            .authenticate_installation(&write.hub, &write.tx, &context)
            .await?;
        let core_installation = write
            .tx
            .local_access_token()
            .await?
            .map(|t| t.installation_id);
        let claim = claim_route(
            &write.hub,
            &hostname,
            &installation.id,
            core_installation.as_deref(),
        )?;
        let route = match (claim, write.hub.route_by_hostname(&hostname)) {
            (Claim::Unchanged, _) => return Ok(()),
            (Claim::TakeOver, Some(existing)) => {
                tracing::info!(
                    hostname,
                    previous_owner = existing.installation_id,
                    "Core took over a route"
                );
                Route {
                    installation_id: installation.id,
                    tunnel_id: tunnel.id,
                    ..existing.clone()
                }
            }
            _ => Route {
                id: new_id(),
                hostname,
                installation_id: installation.id,
                tunnel_id: tunnel.id,
            },
        };
        let (hostname, installation_id) = (route.hostname.clone(), route.installation_id.clone());
        self.save_route(write, route).await?;
        tracing::info!(hostname, installation_id, "Route added");
        Ok(())
    }

    async fn save_route(&self, write: Write<'_>, route: Route) -> Result<()> {
        let previous = write.hub.routes.get(&route.id);
        write.tx.save_route(&route).await?;
        if route::publishes_dns(previous, &route) {
            write
                .tx
                .queue_dns(&route.hostname, &route.tunnel_id, false)
                .await?;
        }
        let Write { tx, mut hub, .. } = write;
        tx.commit().await?;
        hub.offline_since
            .entry(route.id.clone())
            .or_insert_with(|| Instant::now() - super::hub::OFFLINE_BEFORE_DELETION);
        hub.routes.insert(route.id.clone(), route);
        self.0.cloudflare_changed.notify_one();
        Ok(())
    }

    pub async fn routes(&self, dashboard_token: &str) -> Result<Vec<RouteDetails>> {
        self.authentication()?;
        let hub = self.0.hub.lock().await;
        let (tx, at) = self.read().await?;
        authorize(&tx, dashboard_token, at, Role::Administrator).await?;
        Ok(hub
            .routes
            .values()
            .map(|route| route_details(&hub, route))
            .collect())
    }

    pub async fn route(&self, dashboard_token: &str, id: &str) -> Result<RouteDetails> {
        self.authentication()?;
        let hub = self.0.hub.lock().await;
        let (tx, at) = self.read().await?;
        authorize(&tx, dashboard_token, at, Role::Administrator).await?;
        let route = known_route(&hub, id)?;
        Ok(route_details(&hub, route))
    }

    /// Delete an offline route, requiring confirmation for recent activity.
    pub async fn delete_route(&self, dashboard_token: &str, id: &str, force: bool) -> Result<()> {
        self.authentication()?;
        let write = self.write().await?;
        authorize(&write.tx, dashboard_token, write.at, Role::Administrator).await?;
        let route = known_route(&write.hub, id)?.clone();
        if write.hub.is_active(&route) {
            return Err(Error::RouteActive);
        }
        if !force && write.hub.recently_online(id) {
            return Err(Error::RouteRecentlyOnline);
        }
        write.tx.delete_route(&route.id).await?;
        write
            .tx
            .queue_dns(&route.hostname, &route.tunnel_id, true)
            .await?;
        let Write { tx, mut hub, .. } = write;
        tx.commit().await?;
        hub.routes.remove(&route.id);
        hub.offline_since.remove(&route.id);
        self.0.cloudflare_changed.notify_one();
        tracing::info!(
            hostname = route.hostname,
            "Route deleted by an administrator"
        );
        Ok(())
    }
}

/// Decide the claim on the route that has the hostname; log a refusal.
fn claim_route(
    hub: &InterconnectHub,
    hostname: &str,
    installation_id: &str,
    core_installation: Option<&str>,
) -> Result<Claim> {
    let existing = hub.route_by_hostname(hostname);
    route::claim(existing, installation_id, core_installation).inspect_err(|reason| {
        tracing::warn!(
            hostname,
            installation_id,
            owner = existing.map(|r| r.installation_id.as_str()),
            %reason,
            "Route refused"
        );
    })
}

fn known_route<'a>(hub: &'a InterconnectHub, id: &str) -> Result<&'a Route> {
    hub.routes.get(id).ok_or(Error::RouteUnknown)
}

fn route_details(hub: &InterconnectHub, route: &Route) -> RouteDetails {
    RouteDetails {
        id: route.id.clone(),
        hostname: route.hostname.clone(),
        client_id: route.installation_id.clone(),
        active: hub.is_active(route),
    }
}
