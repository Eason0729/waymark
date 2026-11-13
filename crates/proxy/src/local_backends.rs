//! Implementation details for the proxy's local backend inventory.
//! Edge supplies container executions; Devkit supplies local processes.
//! One source publishes the complete inventory to the Interconnect client.

use std::{collections::BTreeMap, sync::Arc};

use waymark_protocol::{ErrorCode, OperationError, validation};

use crate::{BackendRef, Inner, ServiceRoute, forwarding::Forwarding};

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
/// Dropping the writer invalidates discovery and retains registrations.
pub struct ApplicationSource(pub(crate) Arc<Inner>);

/// Backends grouped by label and path.
#[derive(Clone)]
pub(crate) struct ServiceBackends {
    pub route: ServiceRoute,
    pub backends: Vec<(String, BackendRef)>,
}
/// Group every instance's backends by label and route path.
/// Instances that share a route must request the same authorization for it.
pub(crate) fn service_backends(
    instances: &BTreeMap<String, ApplicationInstance>,
) -> Result<BTreeMap<String, Vec<ServiceBackends>>, OperationError> {
    let mut result: BTreeMap<String, Vec<ServiceBackends>> = BTreeMap::new();
    for instance in instances.values() {
        for service in &instance.services {
            validate_service(service)?;
            let routes = result.entry(service.label.clone()).or_default();
            for route in &service.routes {
                add_backend(routes, route, &instance.instance_id, &service.backend)?;
            }
        }
    }
    for routes in result.values_mut() {
        routes.sort_by(|a, b| a.route.path.cmp(&b.route.path));
    }
    Ok(result)
}

fn validate_service(service: &Service) -> Result<(), OperationError> {
    validation::label(&service.label)?;
    let paths: Vec<_> = service.routes.iter().map(|r| r.path.clone()).collect();
    validation::paths(&paths)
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
        let mut replacement = BTreeMap::new();
        for instance in instances {
            if instance.instance_id.is_empty()
                || replacement
                    .insert(instance.instance_id.clone(), instance)
                    .is_some()
            {
                self.invalidate();
                return Err(OperationError::new(
                    ErrorCode::InvalidArgument,
                    "instance_id_invalid",
                ));
            }
        }
        self.replace(replacement)
    }
    pub fn instance_running(
        &mut self,
        instance: ApplicationInstance,
    ) -> Result<(), OperationError> {
        let mut current = self.current_instances()?;
        if instance.instance_id.is_empty() {
            self.invalidate();
            return Err(OperationError::new(
                ErrorCode::InvalidArgument,
                "instance_id_invalid",
            ));
        }
        current.insert(instance.instance_id.clone(), instance);
        self.replace(current)
    }
    pub fn instance_stopped(&mut self, id: &str) -> Result<(), OperationError> {
        let mut current = self.current_instances()?;
        current.remove(id);
        self.replace(current)
    }
    /// Instances last supplied by a complete inventory.
    fn current_instances(&self) -> Result<BTreeMap<String, ApplicationInstance>, OperationError> {
        self.0
            .routing
            .read()
            .expect("routing")
            .instances
            .clone()
            .ok_or_else(|| {
                OperationError::new(ErrorCode::FailedPrecondition, "complete_inventory_required")
            })
    }
    fn replace(
        &mut self,
        replacement: BTreeMap<String, ApplicationInstance>,
    ) -> Result<(), OperationError> {
        let next = match service_backends(&replacement) {
            Ok(s) => s,
            Err(e) => {
                self.invalidate();
                return Err(e);
            }
        };
        let mut routing = self.0.routing.write().expect("routing");
        if routing.stopped {
            return Err(crate::proxy_stopped());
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
        routing.instances = Some(replacement);
        routing.registration_errors.clear();
        self.0.instances_changed.send_modify(|v| *v += 1);
        Ok(())
    }
    pub fn invalidate(&mut self) {
        let mut routing = self.0.routing.write().expect("routing");
        routing.instances = None;
        routing.cancel_session_and_forwarding();
        self.0.instances_changed.send_modify(|v| *v += 1);
    }
}
impl Drop for ApplicationSource {
    fn drop(&mut self) {
        self.invalidate();
    }
}
