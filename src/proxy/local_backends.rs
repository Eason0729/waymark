//! Implementation details for the proxy's local backend inventory.
//! Edge supplies container executions; Devkit supplies local processes.
//! One source publishes the complete inventory to the Interconnect client.

use std::{collections::BTreeMap, sync::Arc};

use crate::protocol::{ErrorCode, OperationError, validation};

use crate::proxy::{BackendRef, Inner, ServiceRoute, forwarding::Forwarding};

/// Requested label and route, paired with their local backend before acceptance.
/// The backend is local configuration and is never serialized into Interconnect messages.
#[derive(Clone)]
pub struct Service {
    /// The most specific DNS label of the public hostname under the zone.
    pub label: String,
    pub route: ServiceRoute,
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

/// Reject an entire label if its services conflict: one path with two authorization rules,
/// or one execution serving a path twice.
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
            if let Err(error) = add_backend(routes, &instance.instance_id, &service) {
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

fn add_backend(
    routes: &mut Vec<ServiceBackends>,
    instance_id: &str,
    Service {
        label,
        route,
        backend,
    }: &Service,
) -> Result<(), OperationError> {
    validation::label(label)?;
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

/// Refuse empty or repeated instance IDs.
fn check_instance_ids(instances: &[ApplicationInstance]) -> Result<(), OperationError> {
    let mut ids = std::collections::BTreeSet::new();
    if instances
        .iter()
        .any(|instance| instance.instance_id.is_empty() || !ids.insert(&instance.instance_id))
    {
        return Err(OperationError::new(
            ErrorCode::InvalidArgument,
            "instance_id_invalid",
        ));
    }
    Ok(())
}

impl ApplicationSource {
    /// Apply the rules of [`Self::replace_instances`] without changing the inventory:
    /// fail where it would invalidate discovery or refuse any label.
    pub fn check(instances: &[ApplicationInstance]) -> Result<(), OperationError> {
        check_instance_ids(instances)?;
        let (_, refused) = collect_backends(instances.to_vec());
        refused.into_values().next().map_or(Ok(()), Err)
    }

    pub fn replace_instances(
        &mut self,
        instances: Vec<ApplicationInstance>,
    ) -> Result<(), OperationError> {
        if let Err(error) = check_instance_ids(&instances) {
            self.invalidate();
            return Err(error);
        }
        let (next, refused) = collect_backends(instances);
        self.0.update_instances(|routing| {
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
            Ok(())
        })
    }
    pub fn invalidate(&mut self) {
        self.0.update_instances(|routing| {
            routing.services = None;
            routing.local_refusals.clear();
            routing.refused_routes.clear();
            routing.cancel_session_and_forwarding();
        });
    }
}
impl Drop for ApplicationSource {
    fn drop(&mut self) {
        self.invalidate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::Authorization;

    fn instance(id: &str, authorization: Authorization) -> ApplicationInstance {
        ApplicationInstance {
            instance_id: id.into(),
            services: vec![Service {
                label: "app".into(),
                route: ServiceRoute::new(None, authorization).unwrap(),
                backend: BackendRef::tcp(([127, 0, 0, 1], 1).into()),
            }],
        }
    }

    #[test]
    fn check_applies_the_inventory_rules() {
        let public = instance("first", Authorization::Public);
        assert!(
            ApplicationSource::check(&[public.clone(), instance("second", Authorization::Public)])
                .is_ok()
        );
        let error =
            ApplicationSource::check(&[public.clone(), instance("second", Authorization::User)])
                .unwrap_err();
        assert_eq!(error.reason, "incompatible_service_configuration");
        let mut twice = public.clone();
        twice.services.extend(public.services.clone());
        assert_eq!(
            ApplicationSource::check(&[twice]).unwrap_err().reason,
            "duplicate_service"
        );
        assert_eq!(
            ApplicationSource::check(&[public.clone(), public])
                .unwrap_err()
                .reason,
            "instance_id_invalid"
        );
    }
}
