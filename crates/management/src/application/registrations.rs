//! Route registration from Interconnect clients and domain administration from the dashboard.
use super::{InterconnectHub, error, new_id};
use crate::{Core, DomainRegistration, persistence::Registration};
use tokio::time::Instant;
use waymark_protocol::{CallContext, ErrorCode, OperationError, interconnect::*, validation};
impl Core {
    /// Add a route for the client's label. Core serializes route writes:
    /// - the same client adding its label again changes nothing;
    /// - another client's label stays theirs (`ALREADY_EXISTS`), unless Core claims it;
    /// - Core's own label is kept against every other client.
    pub(crate) async fn register_route(
        &self,
        context: CallContext,
        input: Route,
    ) -> Result<(), OperationError> {
        validation::label(&input.label)?;
        let hostname = format!("{}.{}", input.label, self.0.config.zone);
        if hostname == self.0.config.hostname {
            return Err(error(ErrorCode::InvalidArgument, "label_reserved"));
        }
        let tunnel = self.provision_tunnel(context.clone()).await?;
        let core_client = self
            .0
            .store
            .local_access_token()
            .await?
            .map(|t| t.client_id);
        let mut hub = self.0.hub.lock().await;
        let client = self.authenticate_client(&context).await?;
        let is_core = core_client.as_deref() == Some(client.client_id.as_str());
        let registration = match hub.registration_by_hostname(&hostname) {
            Some(existing) if existing.client_id == client.client_id => return Ok(()),
            Some(existing) if !is_core => {
                let owner_is_core = core_client.as_deref() == Some(existing.client_id.as_str());
                let reason = if owner_is_core {
                    "label_used_by_core"
                } else {
                    "label_used"
                };
                tracing::warn!(
                    hostname,
                    client_id = client.client_id,
                    owner = existing.client_id,
                    reason,
                    "Route refused"
                );
                return Err(error(ErrorCode::AlreadyExists, reason));
            }
            Some(existing) => {
                tracing::info!(
                    hostname,
                    previous_owner = existing.client_id,
                    "Core took over a route"
                );
                Registration {
                    client_id: client.client_id,
                    tunnel_id: tunnel.id,
                    ..existing.clone()
                }
            }
            None => Registration {
                id: new_id(),
                hostname,
                client_id: client.client_id,
                tunnel_id: tunnel.id,
            },
        };
        let (hostname, client_id) = (
            registration.hostname.clone(),
            registration.client_id.clone(),
        );
        self.save_route(&mut hub, registration).await?;
        tracing::info!(hostname, client_id, "Route registered");
        Ok(())
    }
    async fn save_route(
        &self,
        hub: &mut InterconnectHub,
        registration: Registration,
    ) -> Result<(), OperationError> {
        let previous = hub.registrations.get(&registration.id);
        let tunnel_changed = previous.is_some_and(|p| p.tunnel_id != registration.tunnel_id);
        self.0
            .store
            .commit_route(&registration, tunnel_changed)
            .await?;
        hub.offline_since
            .entry(registration.id.clone())
            .or_insert_with(|| Instant::now() - std::time::Duration::from_secs(3));
        hub.registrations
            .insert(registration.id.clone(), registration);
        self.0.provider_changed.notify_one();
        Ok(())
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
        let hostname = known_registration(&hub, id)?.hostname.clone();
        self.commit_registration_deletion(&mut hub, id).await?;
        tracing::info!(hostname, "Route deleted by an administrator");
        Ok(())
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
        hub.registrations.remove(id);
        hub.offline_since.remove(id);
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
        id: registration.id.clone(),
        hostname: registration.hostname.clone(),
        client_id: registration.client_id.clone(),
        active: hub.is_active(registration),
    }
}
