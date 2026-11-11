//! Route registration from Interconnect clients and domain administration from the dashboard.
use super::{InterconnectHub, error, new_id};
use crate::{Core, DomainRegistration, persistence::Registration};
use tokio::time::Instant;
use waymark_protocol::{CallContext, ErrorCode, OperationError, interconnect::*, validation};
impl Core {
    pub(crate) async fn register_route(
        &self,
        context: CallContext,
        input: AddRouteRequest,
    ) -> Result<Route, OperationError> {
        validation::hostname(&input.hostname)?;
        validation::paths(&input.paths)?;
        let tunnel = self.provision_tunnel(context.clone()).await?;
        let mut hub = self.0.hub.lock().await;
        let client = self.authenticate_client(&context).await?;
        if input.hostname == self.0.config.hostname
            || input.hostname == self.0.config.zone
            || !input
                .hostname
                .ends_with(&format!(".{}", self.0.config.zone))
        {
            return Err(error(ErrorCode::InvalidArgument, "hostname_outside_zone"));
        }
        if let Some(registration) = hub
            .registrations
            .values()
            .find(|d| d.route.hostname == input.hostname)
        {
            let route = &registration.route;
            if route.client_id == client.client_id && route.paths == input.paths {
                return Ok(route.clone());
            }
            return Err(error(ErrorCode::AlreadyExists, "hostname_used"));
        }
        let registration = Registration {
            route: Route {
                id: new_id(),
                hostname: input.hostname,
                paths: input.paths,
                client_id: client.client_id,
            },
            tunnel_id: tunnel.id,
        };
        self.save_route(&mut hub, registration).await
    }
    pub(crate) async fn replace_route_paths(
        &self,
        context: CallContext,
        input: UpdateRouteRequest,
    ) -> Result<Route, OperationError> {
        validation::paths(&input.paths)?;
        let mut hub = self.0.hub.lock().await;
        let client = self.authenticate_client(&context).await?;
        let mut registration = hub
            .registrations
            .get(&input.id)
            .filter(|d| d.route.client_id == client.client_id)
            .cloned()
            .ok_or_else(|| error(ErrorCode::NotFound, "route_unknown"))?;
        if registration.route.paths == input.paths {
            return Ok(registration.route);
        }
        registration.route.paths = input.paths;
        self.save_route(&mut hub, registration).await
    }
    async fn save_route(
        &self,
        hub: &mut InterconnectHub,
        registration: Registration,
    ) -> Result<Route, OperationError> {
        self.0.store.commit_route(&registration).await?;
        let route = registration.route.clone();
        hub.offline_since
            .entry(route.id.clone())
            .or_insert_with(|| Instant::now() - std::time::Duration::from_secs(3));
        hub.registrations.insert(route.id.clone(), registration);
        hub.notify_client(
            &route.client_id,
            server_event::Event::Changed(route.clone()),
        );
        self.0.provider_changed.notify_one();
        Ok(route)
    }
    pub async fn registrations(
        &self,
        acting_user_id: &str,
    ) -> Result<Vec<DomainRegistration>, OperationError> {
        let hub = self.0.hub.lock().await;
        self.require_admin(acting_user_id).await?;
        Ok(hub
            .registrations
            .values()
            .map(|registration| domain_registration(&hub, registration))
            .collect())
    }

    pub async fn registration(
        &self,
        acting_user_id: &str,
        id: &str,
    ) -> Result<DomainRegistration, OperationError> {
        let hub = self.0.hub.lock().await;
        self.require_admin(acting_user_id).await?;
        let registration = known_registration(&hub, id)?;
        Ok(domain_registration(&hub, registration))
    }

    /// Delete only after three continuous seconds offline, without waiting in the request.
    pub async fn delete_registration(
        &self,
        acting_user_id: &str,
        id: &str,
    ) -> Result<(), OperationError> {
        let mut hub = self.0.hub.lock().await;
        self.require_admin(acting_user_id).await?;
        if hub.is_active(known_registration(&hub, id)?) {
            return Err(error(ErrorCode::FailedPrecondition, "route_active"));
        }
        if hub.recently_online(id) {
            return Err(error(
                ErrorCode::FailedPrecondition,
                "route_recently_online",
            ));
        }
        self.commit_registration_deletion(&mut hub, id).await
    }

    async fn commit_registration_deletion(
        &self,
        hub: &mut InterconnectHub,
        id: &str,
    ) -> Result<(), OperationError> {
        self.0
            .store
            .delete_route(known_registration(hub, id)?)
            .await?;
        let registration = hub.registrations.remove(id).expect("ordered deletion");
        hub.offline_since.remove(id);
        hub.notify_client(
            &registration.route.client_id,
            server_event::Event::Deleted(Deleted { id: id.into() }),
        );
        self.0.provider_changed.notify_one();
        Ok(())
    }
}

fn known_registration<'a>(
    hub: &'a InterconnectHub,
    id: &str,
) -> Result<&'a Registration, OperationError> {
    hub.registrations
        .get(id)
        .ok_or_else(|| error(ErrorCode::NotFound, "route_unknown"))
}

fn domain_registration(hub: &InterconnectHub, registration: &Registration) -> DomainRegistration {
    DomainRegistration {
        route: registration.route.clone(),
        active: hub.is_active(registration),
    }
}
