use crate::{
    Diagnostic, Error, backend,
    labels::Labels,
    observation::{Container, Event},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use waymark_proxy::{ApplicationInstance, BackendRef, Service};

struct Instance {
    started_at: i128,
    addresses: Vec<SocketAddr>,
    labels: Labels,
    backend: BackendRef,
    application: ApplicationInstance,
}

/// A route's service address: hostname and path.
type RouteKey = (String, String);

impl Instance {
    /// Keep execution identity across network changes. Keep its connector
    /// only while the addresses are unchanged, so existing streams survive
    /// ordinary inspection and replica additions.
    fn new(
        started_at: i128,
        addresses: Vec<SocketAddr>,
        labels: Labels,
        previous: Option<&Instance>,
    ) -> Self {
        let instance_id = previous
            .map(|i| i.application.instance_id.clone())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let backend = previous
            .filter(|i| i.addresses == addresses)
            .map(|i| i.backend.clone())
            .unwrap_or_else(|| backend::connector(addresses.clone()));
        let application = ApplicationInstance {
            instance_id,
            services: labels
                .hosts
                .iter()
                .map(|host| Service {
                    hostname: host.clone(),
                    routes: labels.routes.clone(),
                    backend: backend.clone(),
                })
                .collect(),
        };
        Self {
            started_at,
            addresses,
            labels,
            backend,
            application,
        }
    }

    /// Remove the incompatible routes and every service left without routes.
    /// Returns whether any service lost all of its routes.
    fn remove_routes(&mut self, incompatible: &BTreeSet<RouteKey>) -> bool {
        let services = &mut self.application.services;
        for service in services.iter_mut() {
            service.routes.retain(|route| {
                !incompatible.contains(&(service.hostname.clone(), route.path.clone()))
            });
        }
        let emptied = services.iter().any(|s| s.routes.is_empty());
        services.retain(|s| !s.routes.is_empty());
        emptied
    }
}

/// Docker container IDs stay private; execution IDs are opaque to the receiver.
#[derive(Default)]
pub(crate) struct Instances(BTreeMap<String, Instance>);

impl Instances {
    /// Retire only the execution that existed at the event time. Buffered events
    /// from an earlier execution cannot retire an already inspected replacement.
    pub fn retire(&mut self, event: &Event) -> bool {
        if event.kind != "container" || !matches!(event.action.as_str(), "die" | "stop" | "destroy")
        {
            return false;
        }
        let Some(id) = event.actor.as_ref().map(|a| &a.id) else {
            return false;
        };
        if self
            .0
            .get(id)
            .is_some_and(|i| i.started_at <= i128::from(event.time_nano))
        {
            self.0.remove(id);
            return true;
        }
        false
    }

    /// Replace the inventory with the running, labelled containers, then drop
    /// routes whose configuration conflicts at a shared service address.
    pub fn refresh(&mut self, containers: Vec<Container>) -> Result<Vec<Diagnostic>, Error> {
        let mut next = BTreeMap::new();
        let mut diagnostics = Vec::new();
        for container in containers {
            if !container.state.running {
                continue;
            }
            let Some(instance) = self.inspect(&container, &mut diagnostics)? else {
                continue;
            };
            if next.insert(container.id, instance).is_some() {
                return Err(Error::Response("duplicate container ID"));
            }
        }
        self.0 = next;
        let incompatible = self.incompatible_routes();
        for (id, instance) in &mut self.0 {
            if instance.remove_routes(&incompatible) {
                diagnostics.push(diagnostic(
                    id,
                    "incompatible configuration at a shared service address",
                ));
            }
        }
        Ok(diagnostics)
    }

    /// Build the next instance for a running container. A container without
    /// Waymark labels yields `None`; an invalid one also records a diagnostic.
    fn inspect(
        &mut self,
        container: &Container,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<Option<Instance>, Error> {
        let labels = match Labels::parse(&container.config.labels) {
            Ok(Some(labels)) => labels,
            Ok(None) => return Ok(None),
            Err(message) => {
                diagnostics.push(diagnostic(&container.id, message));
                return Ok(None);
            }
        };
        let started_at = OffsetDateTime::parse(&container.state.started_at, &Rfc3339)
            .map_err(|_| Error::Response("invalid execution start time"))?
            .unix_timestamp_nanos();
        let addresses = match backend::addresses(container, labels.port) {
            Ok(addresses) => addresses,
            Err(message) => {
                diagnostics.push(diagnostic(&container.id, message));
                return Ok(None);
            }
        };
        let previous = self
            .0
            .remove(&container.id)
            .filter(|i| i.started_at == started_at);
        Ok(Some(Instance::new(
            started_at,
            addresses,
            labels,
            previous.as_ref(),
        )))
    }

    /// Reject every participant of a conflicting hostname, independent of
    /// enumeration order. A different hostname on the same container survives.
    fn incompatible_routes(&self) -> BTreeSet<RouteKey> {
        let mut configurations = BTreeMap::<RouteKey, (&Labels, bool)>::new();
        let routes = self.0.values().flat_map(|instance| {
            let labels = &instance.labels;
            labels.hosts.iter().flat_map(move |host| {
                labels
                    .routes
                    .iter()
                    .map(move |route| ((host.clone(), route.path.clone()), labels))
            })
        });
        for (key, labels) in routes {
            configurations
                .entry(key)
                .and_modify(|(previous, incompatible)| {
                    *incompatible |=
                        previous.port != labels.port || previous.routes != labels.routes;
                })
                .or_insert((labels, false));
        }
        configurations
            .into_iter()
            .filter(|(_, (_, bad))| *bad)
            .map(|(key, _)| key)
            .collect()
    }

    pub fn applications(&self) -> Vec<ApplicationInstance> {
        self.0
            .values()
            .filter(|i| !i.application.services.is_empty())
            .map(|i| i.application.clone())
            .collect()
    }
}

fn diagnostic(id: &str, message: &str) -> Diagnostic {
    Diagnostic {
        container_id: Some(id.into()),
        message: message.into(),
    }
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn container(started_at: &str) -> Container {
        serde_json::from_value(json!({
            "Id":"abc", "State":{"Running":true,"StartedAt":started_at},
            "Config":{"Labels":{"waymark.host":"app.example.test","waymark.port":"80","waymark.auth":"public"}},
            "HostConfig":{"NetworkMode":"bridge"},
            "NetworkSettings":{"Networks":{"bridge":{"IPAddress":"127.0.0.1"}}}
        })).unwrap()
    }
    #[test]
    fn execution_identity_survives_inspection_but_changes_after_restart() {
        let mut instances = Instances::default();
        instances
            .refresh(vec![container("2026-11-03T00:00:00Z")])
            .unwrap();
        let original = instances.applications()[0].instance_id.clone();
        instances
            .refresh(vec![container("2026-11-03T00:00:00Z")])
            .unwrap();
        assert_eq!(instances.applications()[0].instance_id, original);
        instances
            .refresh(vec![container("2026-11-03T01:00:00Z")])
            .unwrap();
        assert_ne!(instances.applications()[0].instance_id, original);
        let old_die = Event {
            kind: "container".into(),
            action: "die".into(),
            actor: Some(crate::observation::Actor { id: "abc".into() }),
            time_nano: OffsetDateTime::parse("2026-11-03T00:30:00Z", &Rfc3339)
                .unwrap()
                .unix_timestamp_nanos() as i64,
        };
        assert!(!instances.retire(&old_die));
        let new_die = Event {
            time_nano: old_die.time_nano + 3_600_000_000_000,
            ..old_die
        };
        assert!(instances.retire(&new_die));
        assert!(!instances.retire(&new_die));
    }
}
