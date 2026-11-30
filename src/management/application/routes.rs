//! Route management for Interconnect installations and route administration from the dashboard.
use super::{
    InterconnectHub,
    authorization::{Role, authorize},
    new_id,
};
use crate::management::{
    Core, RouteDetails,
    domain::route::{self, Claim, Route},
    error::{Error, Result},
};
use crate::protocol::{CallContext, validation};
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
        // Provisioning calls Cloudflare, so it runs without the hub or a transaction. An
        // installation needs its tunnel even if this route is refused.
        let tunnel = self.provision_tunnel(context.clone()).await?;
        let write = self.write().await?;
        let tx = &write.tx;
        let installation = self
            .authenticate_installation(&write.hub, tx, &context)
            .await?;
        let core_installation = tx.local_access_token().await?.map(|t| t.installation_id);
        let existing = tx.route_by_hostname(&hostname).await?;
        let claim = route::claim(
            existing.as_ref(),
            &installation.id,
            core_installation.as_deref(),
        )
        .inspect_err(|reason| {
            tracing::warn!(
                hostname,
                installation_id = installation.id,
                owner = existing.as_ref().map(|r| r.installation_id.as_str()),
                %reason,
                "Route refused"
            );
        })?;
        let saved = match (claim, &existing) {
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
        tx.save_route(&saved).await?;
        if route::publishes_dns(existing.as_ref(), &saved) {
            tx.queue_dns(&saved.hostname, &saved.tunnel_id, false)
                .await?;
        }
        write.commit().await?;
        self.0.cloudflare_changed.notify_one();
        tracing::info!(
            hostname = saved.hostname,
            installation_id = saved.installation_id,
            "Route added"
        );
        Ok(())
    }

    pub async fn routes(&self, dashboard_token: &str) -> Result<Vec<RouteDetails>> {
        self.ensure_running()?;
        let hub = self.0.hub.lock().await;
        let (tx, at) = self.read().await?;
        authorize(&tx, dashboard_token, at, Role::Administrator).await?;
        Ok(tx
            .routes()
            .await?
            .iter()
            .map(|route| route_details(&hub, route))
            .collect())
    }

    pub async fn route(&self, dashboard_token: &str, id: &str) -> Result<RouteDetails> {
        self.ensure_running()?;
        let hub = self.0.hub.lock().await;
        let (tx, at) = self.read().await?;
        authorize(&tx, dashboard_token, at, Role::Administrator).await?;
        let route = tx.route(id).await?.ok_or(Error::RouteUnknown)?;
        Ok(route_details(&hub, &route))
    }

    /// Delete an offline route, requiring confirmation for recent activity. An unknown route is
    /// already deleted.
    pub async fn delete_route(&self, dashboard_token: &str, id: &str, force: bool) -> Result<()> {
        self.ensure_running()?;
        let write = self.write().await?;
        let (tx, hub) = (&write.tx, &write.hub);
        authorize(tx, dashboard_token, write.at, Role::Administrator).await?;
        let Some(route) = tx.route(id).await? else {
            return Ok(());
        };
        route::check_deletion(hub.is_active(&route), hub.recently_online(&route), force)?;
        tx.delete_route(&route.id).await?;
        tx.queue_dns(&route.hostname, &route.tunnel_id, true)
            .await?;
        write.commit().await?;
        self.0.cloudflare_changed.notify_one();
        tracing::info!(
            hostname = route.hostname,
            "Route deleted by an administrator"
        );
        Ok(())
    }
}

fn route_details(hub: &InterconnectHub, route: &Route) -> RouteDetails {
    RouteDetails {
        id: route.id.clone(),
        hostname: route.hostname.clone(),
        client_id: route.installation_id.clone(),
        active: hub.is_active(route),
    }
}
