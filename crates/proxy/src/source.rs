//! Implementation details for the proxy's local backend inventory.
//! Edge supplies container executions; Devkit supplies local processes.
//! One source publishes the complete inventory to the Interconnect client.

use std::{collections::BTreeMap, sync::Arc};

use waymark_protocol::{ErrorCode, OperationError, validation};

use crate::{BackendRef, Inner, ServiceRoute};

/// Requested hostname and routes, paired with their local backend before acceptance.
/// The backend is local configuration and is never serialized into Interconnect messages.
#[derive(Clone)]
pub struct Service {
    pub hostname: String,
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

/// Backends grouped by public hostname and path.
#[derive(Clone)]
pub(crate) struct ServiceBackends {
    pub route: ServiceRoute,
    pub backends: Vec<(String, BackendRef)>,
}
pub(crate) fn services(
    instances: &BTreeMap<String, ApplicationInstance>,
) -> Result<BTreeMap<String, Vec<ServiceBackends>>, OperationError> {
    let mut result: BTreeMap<String, Vec<ServiceBackends>> = BTreeMap::new();
    for instance in instances.values() {
        for service in &instance.services {
            validation::hostname(&service.hostname)?;
            validation::paths(
                &service
                    .routes
                    .iter()
                    .map(|r| r.path.clone())
                    .collect::<Vec<_>>(),
            )?;
            let routes = result.entry(service.hostname.clone()).or_default();
            for route in &service.routes {
                if let Some(existing) = routes.iter_mut().find(|r| r.route.path == route.path) {
                    if existing.route != *route {
                        return Err(OperationError::new(
                            ErrorCode::InvalidArgument,
                            "incompatible_service_configuration",
                        ));
                    }
                    if existing
                        .backends
                        .iter()
                        .any(|(id, _)| id == &instance.instance_id)
                    {
                        return Err(OperationError::new(
                            ErrorCode::InvalidArgument,
                            "duplicate_service",
                        ));
                    }
                    existing
                        .backends
                        .push((instance.instance_id.clone(), service.backend.clone()));
                } else {
                    routes.push(ServiceBackends {
                        route: route.clone(),
                        backends: vec![(instance.instance_id.clone(), service.backend.clone())],
                    });
                }
            }
        }
    }
    for routes in result.values_mut() {
        routes.sort_by(|a, b| a.route.path.cmp(&b.route.path));
    }
    Ok(result)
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
        let mut current = self
            .0
            .state
            .read()
            .expect("routing")
            .instances
            .clone()
            .ok_or_else(|| {
                OperationError::new(ErrorCode::FailedPrecondition, "complete_inventory_required")
            })?;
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
        let mut current = self
            .0
            .state
            .read()
            .expect("routing")
            .instances
            .clone()
            .ok_or_else(|| {
                OperationError::new(ErrorCode::FailedPrecondition, "complete_inventory_required")
            })?;
        current.remove(id);
        self.replace(current)
    }
    fn replace(
        &mut self,
        replacement: BTreeMap<String, ApplicationInstance>,
    ) -> Result<(), OperationError> {
        let next = match services(&replacement) {
            Ok(s) => s,
            Err(e) => {
                self.invalidate();
                return Err(e);
            }
        };
        let mut state = self.0.state.write().expect("routing");
        if state.stopped {
            return Err(OperationError::new(ErrorCode::Unavailable, "proxy_stopped"));
        }
        // Removed executions stop immediately. A configuration change waits for UpdateRoute acceptance.
        for ((hostname, path), forwarding) in &state.forwarding {
            let backends = next
                .get(hostname)
                .and_then(|rs| rs.iter().find(|r| r.route.path == *path))
                .map(|r| r.backends.clone())
                .unwrap_or_default();
            forwarding.update_backends(backends);
        }
        state.instances = Some(replacement);
        state.registration_errors.clear();
        self.0.changed.send_modify(|v| *v += 1);
        Ok(())
    }
    pub fn invalidate(&mut self) {
        let mut state = self.0.state.write().expect("routing");
        state.instances = None;
        if let Some(cancel) = &state.session_cancel {
            cancel.cancel();
        }
        for f in state.forwarding.values() {
            f.cancel.cancel();
        }
        state.forwarding.clear();
        self.0.changed.send_modify(|v| *v += 1);
    }
}
impl Drop for ApplicationSource {
    fn drop(&mut self) {
        self.invalidate();
    }
}
