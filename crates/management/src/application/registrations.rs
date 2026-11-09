use super::state::State;
use super::state::*;
use crate::{Core, persistence::Registration};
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
        let mut state = self.0.state.lock().await;
        let client = self.authenticate_client(&context).await?;
        if input.hostname == self.0.config.hostname
            || input.hostname == self.0.config.zone
            || !input
                .hostname
                .ends_with(&format!(".{}", self.0.config.zone))
        {
            return Err(error(ErrorCode::InvalidArgument, "hostname_outside_zone"));
        }
        if let Some(registration) = state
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
                id: id(),
                hostname: input.hostname,
                paths: input.paths,
                client_id: client.client_id,
            },
            tunnel_id: tunnel.id,
        };
        self.save_route(&mut state, registration).await
    }
    pub(crate) async fn replace_route_paths(
        &self,
        context: CallContext,
        input: UpdateRouteRequest,
    ) -> Result<Route, OperationError> {
        validation::paths(&input.paths)?;
        let mut state = self.0.state.lock().await;
        let client = self.authenticate_client(&context).await?;
        let mut registration = state
            .registrations
            .get(&input.id)
            .filter(|d| d.route.client_id == client.client_id)
            .cloned()
            .ok_or_else(|| error(ErrorCode::NotFound, "route_unknown"))?;
        if registration.route.paths == input.paths {
            return Ok(registration.route);
        }
        registration.route.paths = input.paths;
        self.save_route(&mut state, registration).await
    }
    pub(super) async fn save_route(
        &self,
        state: &mut State,
        registration: Registration,
    ) -> Result<Route, OperationError> {
        self.0.store.commit_route(&registration).await?;
        let route = registration.route.clone();
        state.registrations.insert(route.id.clone(), registration);
        if let Some(session) = state.sessions.get(&route.client_id) {
            session.send(server_event::Event::Changed(route.clone()));
        }
        self.0.provider_changed.notify_one();
        Ok(route)
    }
    pub async fn domains(
        &self,
        acting_user_id: &str,
    ) -> Result<Vec<crate::DomainRegistration>, OperationError> {
        let state = self.0.state.lock().await;
        self.require_admin(acting_user_id).await?;
        Ok(state
            .registrations
            .values()
            .map(|d| crate::DomainRegistration {
                route: d.route.clone(),
                active: active(&state, d),
            })
            .collect())
    }
    pub async fn domain(
        &self,
        acting_user_id: &str,
        id: &str,
    ) -> Result<crate::DomainRegistration, OperationError> {
        let state = self.0.state.lock().await;
        self.require_admin(acting_user_id).await?;
        let registration = state
            .registrations
            .get(id)
            .ok_or_else(|| error(ErrorCode::NotFound, "route_unknown"))?;
        Ok(crate::DomainRegistration {
            route: registration.route.clone(),
            active: active(&state, registration),
        })
    }
    pub async fn delete_domain(
        &self,
        acting_user_id: &str,
        id: &str,
    ) -> Result<(), OperationError> {
        let activation = {
            let state = self.0.state.lock().await;
            self.require_admin(acting_user_id).await?;
            let d = state
                .registrations
                .get(id)
                .ok_or_else(|| error(ErrorCode::NotFound, "route_unknown"))?;
            if active(&state, d) {
                return Err(error(ErrorCode::FailedPrecondition, "route_active"));
            }
            state.activations.get(id).copied().unwrap_or_default()
        };
        tokio::select! {biased; _=self.0.shutdown.cancelled()=>return Err(error(ErrorCode::Unavailable,"service_stopped")), _=tokio::time::sleep(std::time::Duration::from_secs(2))=>()}
        let mut state = self.0.state.lock().await;
        self.require_admin(acting_user_id).await?;
        let d = state
            .registrations
            .get(id)
            .ok_or_else(|| error(ErrorCode::NotFound, "route_unknown"))?;
        if active(&state, d) || state.activations.get(id).copied().unwrap_or_default() != activation
        {
            return Err(error(ErrorCode::FailedPrecondition, "route_activated"));
        }
        self.delete_record(&mut state, id).await
    }
    pub(super) async fn delete_record(
        &self,
        state: &mut State,
        id: &str,
    ) -> Result<(), OperationError> {
        let registration = state
            .registrations
            .get(id)
            .ok_or_else(|| error(ErrorCode::NotFound, "route_unknown"))?;
        self.0.store.delete_route(registration).await?;
        let registration = state.registrations.remove(id).expect("ordered deletion");
        state.activations.remove(id);
        if let Some(s) = state.sessions.get(&registration.route.client_id) {
            s.send(server_event::Event::Deleted(Deleted { id: id.into() }));
        }
        self.0.provider_changed.notify_one();
        Ok(())
    }
}
