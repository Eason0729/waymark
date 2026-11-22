//! Route management for Interconnect installations and route administration from the dashboard.
use super::{InterconnectHub, error, new_id};
use crate::management::{Core, RouteDetails, persistence::RouteRecord};
use crate::protocol::{CallContext, ErrorCode, OperationError, validation, *};
use tokio::time::Instant;
impl Core {
    /// Add a route for the installation's label. Core serializes route writes:
    /// - the same installation adding its label again changes nothing;
    /// - another installation's label stays theirs (`ALREADY_EXISTS`), unless Core claims it;
    /// - Core's own label is kept against every other installation.
    pub(crate) async fn record_route(
        &self,
        context: CallContext,
        input: Route,
    ) -> Result<(), OperationError> {
        validation::label(&input.label)?;
        let hostname = format!("{}.{}", input.label, self.0.config.zone);
        if hostname == self.0.config.hostname {
            return Err(error(ErrorCode::InvalidArgument, "label_reserved"));
        }
        let core_installation = self
            .0
            .store
            .local_access_token()
            .await?
            .map(|t| t.installation_id);
        {
            let hub = self.0.hub.lock().await;
            let installation = self.authenticate_installation(&hub, &context).await?;
            if !can_add_route(
                &hub,
                &hostname,
                &installation.id,
                core_installation.as_deref(),
            )? {
                return Ok(());
            }
        }
        let tunnel = self.provision_tunnel(context.clone()).await?;
        let mut hub = self.0.hub.lock().await;
        let installation = self.authenticate_installation(&hub, &context).await?;
        if !can_add_route(
            &hub,
            &hostname,
            &installation.id,
            core_installation.as_deref(),
        )? {
            return Ok(());
        }
        let route = match hub.route_by_hostname(&hostname) {
            Some(existing) => {
                tracing::info!(
                    hostname,
                    previous_owner = existing.installation_id,
                    "Core took over a route"
                );
                RouteRecord {
                    installation_id: installation.id,
                    tunnel_id: tunnel.id,
                    ..existing.clone()
                }
            }
            None => RouteRecord {
                id: new_id(),
                hostname,
                installation_id: installation.id,
                tunnel_id: tunnel.id,
            },
        };
        let (hostname, installation_id) = (route.hostname.clone(), route.installation_id.clone());
        self.save_route(&mut hub, route).await?;
        tracing::info!(hostname, installation_id, "Route added");
        Ok(())
    }
    async fn save_route(
        &self,
        hub: &mut InterconnectHub,
        route: RouteRecord,
    ) -> Result<(), OperationError> {
        let previous = hub.routes.get(&route.id);
        let tunnel_changed = previous.is_some_and(|p| p.tunnel_id != route.tunnel_id);
        self.0.store.commit_route(&route, tunnel_changed).await?;
        hub.offline_since
            .entry(route.id.clone())
            .or_insert_with(|| Instant::now() - super::hub::OFFLINE_BEFORE_DELETION);
        hub.routes.insert(route.id.clone(), route);
        self.0.cloudflare_changed.notify_one();
        Ok(())
    }
    pub async fn routes(&self, acting_user_id: &str) -> Result<Vec<RouteDetails>, OperationError> {
        let hub = self.0.hub.lock().await;
        self.require_admin(acting_user_id).await?;
        Ok(hub
            .routes
            .values()
            .map(|route| route_details(&hub, route))
            .collect())
    }

    pub async fn route(
        &self,
        acting_user_id: &str,
        id: &str,
    ) -> Result<RouteDetails, OperationError> {
        let hub = self.0.hub.lock().await;
        self.require_admin(acting_user_id).await?;
        let route = known_route(&hub, id)?;
        Ok(route_details(&hub, route))
    }

    /// Delete an offline route, requiring confirmation for recent activity.
    pub async fn delete_route(
        &self,
        acting_user_id: &str,
        id: &str,
        force: bool,
    ) -> Result<(), OperationError> {
        let mut hub = self.0.hub.lock().await;
        self.require_admin(acting_user_id).await?;
        let route = known_route(&hub, id)?.clone();
        if hub.is_active(&route) {
            return Err(error(ErrorCode::FailedPrecondition, "route_active"));
        }
        if !force && hub.recently_online(id) {
            return Err(error(
                ErrorCode::FailedPrecondition,
                "route_recently_online",
            ));
        }
        self.commit_route_deletion(&mut hub, &route).await?;
        tracing::info!(
            hostname = route.hostname,
            "Route deleted by an administrator"
        );
        Ok(())
    }

    async fn commit_route_deletion(
        &self,
        hub: &mut InterconnectHub,
        route: &RouteRecord,
    ) -> Result<(), OperationError> {
        self.0.store.delete_route(route).await?;
        hub.routes.remove(&route.id);
        hub.offline_since.remove(&route.id);
        self.0.cloudflare_changed.notify_one();
        Ok(())
    }
}

fn can_add_route(
    hub: &InterconnectHub,
    hostname: &str,
    installation_id: &str,
    core_installation: Option<&str>,
) -> Result<bool, OperationError> {
    let Some(existing) = hub.route_by_hostname(hostname) else {
        return Ok(true);
    };
    if existing.installation_id == installation_id {
        return Ok(false);
    }
    if core_installation == Some(installation_id) {
        return Ok(true);
    }
    let reason = if core_installation == Some(existing.installation_id.as_str()) {
        "label_used_by_core"
    } else {
        "label_used"
    };
    tracing::warn!(
        hostname,
        installation_id,
        owner = existing.installation_id,
        reason,
        "Route refused"
    );
    Err(error(ErrorCode::AlreadyExists, reason))
}

fn known_route<'a>(hub: &'a InterconnectHub, id: &str) -> Result<&'a RouteRecord, OperationError> {
    hub.routes
        .get(id)
        .ok_or_else(|| error(ErrorCode::NotFound, "route_unknown"))
}

fn route_details(hub: &InterconnectHub, route: &RouteRecord) -> RouteDetails {
    RouteDetails {
        id: route.id.clone(),
        hostname: route.hostname.clone(),
        client_id: route.installation_id.clone(),
        active: hub.is_active(route),
    }
}
