//! Implementation details for the proxy's local backend inventory.
//! Edge supplies container executions; Devkit supplies local processes.
//! One source publishes the complete inventory to the Interconnect client.

use std::{collections::BTreeMap, sync::Arc};

use crate::protocol::{ErrorCode, OperationError, validation};

use crate::proxy::{BackendRef, Inner, ServiceRoute, forwarding::Forwarding};

/// Requested label and routes, paired with their local backend before acceptance.
/// The backend is local configuration and is never serialized into Interconnect messages.
#[derive(Clone)]
pub struct Service {
    /// The most specific DNS label of the public hostname under the zone.
    pub label: String,
    pub routes: Vec<ServiceRoute>,
    pub backend: BackendRef,
}

/// One observed application execution. A restart must receive another instance ID.
#[derive(Clone)]
pub struct ApplicationInstance {
    pub instance_id: String,
    pub services: Vec<Service>,
}

/// Single writer of the local instance inventory shared with the Interconnect client.
/// Dropping the writer invalidates discovery and retains routes.
pub struct ApplicationSource(pub(super) Arc<Inner>);

/// Backends grouped by label and path.
#[derive(Clone)]
pub(crate) struct ServiceBackends {
    pub route: ServiceRoute,
    pub backends: Vec<(String, BackendRef)>,
}
pub(crate) type ServiceBackendsByLabel = BTreeMap<String, Vec<ServiceBackends>>;

/// Reject an entire label if its paths conflict. A shorter path must never pick up traffic
/// configured with a different authorization rule on that label.
fn collect_backends(
    instances: Vec<ApplicationInstance>,
) -> (ServiceBackendsByLabel, BTreeMap<String, OperationError>) {
    let mut backends = ServiceBackendsByLabel::new();
    let mut refused = BTreeMap::new();
    for instance in instances {
        for service in instance.services {
            if refused.contains_key(&service.label) {
                continue;
            }
            let routes = backends.entry(service.label.clone()).or_default();
            if let Err(error) = add_service(routes, &instance.instance_id, &service) {
                backends.remove(&service.label);
                refused.insert(service.label, error);
            }
        }
    }
    for routes in backends.values_mut() {
        routes.sort_by(|a, b| a.route.path.cmp(&b.route.path));
    }
    (backends, refused)
}

fn add_service(
    routes: &mut Vec<ServiceBackends>,
    instance_id: &str,
    service: &Service,
) -> Result<(), OperationError> {
    validation::label(&service.label)?;
    let paths: Vec<_> = service.routes.iter().map(|r| r.path.clone()).collect();
    validation::paths(&paths)?;
    for route in &service.routes {
        add_backend(routes, route, instance_id, &service.backend)?;
    }
    Ok(())
}

fn add_backend(
    routes: &mut Vec<ServiceBackends>,
    route: &ServiceRoute,
    instance_id: &str,
    backend: &BackendRef,
) -> Result<(), OperationError> {
    let Some(existing) = routes.iter_mut().find(|r| r.route.path == route.path) else {
        routes.push(ServiceBackends {
            route: route.clone(),
            backends: vec![(instance_id.to_owned(), backend.clone())],
        });
        return Ok(());
    };
    if existing.route != *route {
        return Err(OperationError::new(
            ErrorCode::InvalidArgument,
            "incompatible_service_configuration",
        ));
    }
    if existing.backends.iter().any(|(id, _)| id == instance_id) {
        return Err(OperationError::new(
            ErrorCode::InvalidArgument,
            "duplicate_service",
        ));
    }
    existing
        .backends
        .push((instance_id.to_owned(), backend.clone()));
    Ok(())
}

/// Whether `label` forwards exactly `routes`: the same paths with the same authorization.
fn routes_unchanged(
    forwarding: &BTreeMap<(String, String), Arc<Forwarding>>,
    label: &str,
    routes: &[ServiceBackends],
) -> bool {
    let current: Vec<_> = forwarding.iter().filter(|((l, _), _)| l == label).collect();
    current.len() == routes.len()
        && current.iter().all(|((_, path), forwarding)| {
            routes
                .iter()
                .any(|r| r.route.path == *path && r.route.authorization == forwarding.authorization)
        })
}

impl ApplicationSource {
    pub fn replace_instances(
        &mut self,
        instances: Vec<ApplicationInstance>,
    ) -> Result<(), OperationError> {
        let mut ids = std::collections::BTreeSet::new();
        if instances
            .iter()
            .any(|instance| instance.instance_id.is_empty() || !ids.insert(&instance.instance_id))
        {
            self.invalidate();
            return Err(OperationError::new(
                ErrorCode::InvalidArgument,
                "instance_id_invalid",
            ));
        }
        let (next, refused) = collect_backends(instances);
        let mut routing = self.0.routing.write().expect("routing");
        if routing.stopped {
            return Err(crate::proxy::proxy_stopped());
        }
        // Removed executions stop immediately. A label whose routes changed keeps no backends
        // until the client rebuilds its forwarding; otherwise a backend would be reachable by
        // the previous authorization, or through a shorter path of the previous routes.
        for ((label, path), forwarding) in &routing.forwarding {
            let backends = next
                .get(label)
                .filter(|routes| routes_unchanged(&routing.forwarding, label, routes))
                .and_then(|rs| rs.iter().find(|r| r.route.path == *path))
                .map(|r| r.backends.clone())
                .unwrap_or_default();
            forwarding.update_backends(backends);
        }
        super::runner::log_refused_routes(&routing.local_refusals, &refused);
        routing.services = Some(next);
        routing.local_refusals = refused;
        routing.refused_routes.clear();
        self.0.instances_changed.send_modify(|v| *v += 1);
        self.0.routing_changed.send_modify(|v| *v += 1);
        Ok(())
    }
    pub fn invalidate(&mut self) {
        let mut routing = self.0.routing.write().expect("routing");
        routing.services = None;
        routing.local_refusals.clear();
        routing.refused_routes.clear();
        routing.cancel_session_and_forwarding();
        self.0.instances_changed.send_modify(|v| *v += 1);
    }
}
impl Drop for ApplicationSource {
    fn drop(&mut self) {
        self.invalidate();
    }
}
