//! Interconnect hub: the registrations Core serves and each client's live `Connect` session.
//! Core holds the hub's mutex to order a registration write with the activity it depends on.
use crate::persistence::Registration;
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use waymark_protocol::OperationError;

/// A deletion waits until a route has been offline this long.
const OFFLINE_BEFORE_DELETION: std::time::Duration = std::time::Duration::from_secs(3);

pub(crate) struct InterconnectSession {
    pub id: String,
    pub cancel: CancellationToken,
    /// The error `Connect` returns when Core ends the session.
    pub terminal: Arc<std::sync::Mutex<Option<OperationError>>>,
    /// Hostnames of the labels in the client's latest `Labels` report.
    pub active_hostnames: HashSet<String>,
}
impl InterconnectSession {
    pub fn stop(&self, error: OperationError) {
        *self.terminal.lock().expect("terminal lock") = Some(error);
        self.cancel.cancel();
    }
}

pub(crate) struct InterconnectHub {
    /// Registrations by route ID, mirrored from persistence.
    pub registrations: BTreeMap<String, Registration>,
    /// The current Interconnect session of each client, by client ID.
    pub sessions: BTreeMap<String, InterconnectSession>,
    pub offline_since: BTreeMap<String, Instant>,
}
impl InterconnectHub {
    pub fn new(registrations: BTreeMap<String, Registration>) -> Self {
        // Retained routes get a full offline window after restart.
        let offline_since = registrations
            .keys()
            .map(|id| (id.clone(), Instant::now()))
            .collect();
        Self {
            registrations,
            sessions: BTreeMap::new(),
            offline_since,
        }
    }

    /// A registration is active when its client's current session reports its label.
    pub fn is_active(&self, registration: &Registration) -> bool {
        self.sessions
            .get(&registration.client_id)
            .filter(|session| !session.cancel.is_cancelled())
            .is_some_and(|session| session.active_hostnames.contains(&registration.hostname))
    }

    pub fn registration_by_hostname(&self, hostname: &str) -> Option<&Registration> {
        self.registrations
            .values()
            .find(|registration| registration.hostname == hostname)
    }

    /// Replace the client's active hostnames.
    pub fn report_active(&mut self, client_id: &str, active: HashSet<String>) {
        let Some(session) = self.sessions.get_mut(client_id) else {
            return;
        };
        let previous = std::mem::replace(&mut session.active_hostnames, active.clone());
        self.record_transitions(client_id, &previous, &active);
    }

    /// Remove the client's session; its routes go offline.
    pub fn end_session(&mut self, client_id: &str) -> Option<InterconnectSession> {
        let session = self.sessions.remove(client_id)?;
        self.record_transitions(client_id, &session.active_hostnames, &HashSet::new());
        Some(session)
    }

    /// Record when each of the client's routes went online or offline.
    fn record_transitions(
        &mut self,
        client_id: &str,
        previous: &HashSet<String>,
        active: &HashSet<String>,
    ) {
        let owned = self
            .registrations
            .values()
            .filter(|registration| registration.client_id == client_id);
        for registration in owned {
            let was = previous.contains(&registration.hostname);
            let is = active.contains(&registration.hostname);
            if is {
                self.offline_since.remove(&registration.id);
            } else if was {
                self.offline_since
                    .insert(registration.id.clone(), Instant::now());
            }
        }
    }

    pub fn recently_online(&self, route_id: &str) -> bool {
        self.offline_since
            .get(route_id)
            .is_none_or(|since| since.elapsed() < OFFLINE_BEFORE_DELETION)
    }

    /// A client is connected while its current session is open.
    pub fn is_connected(&self, client_id: &str) -> bool {
        self.sessions
            .get(client_id)
            .is_some_and(|session| !session.cancel.is_cancelled())
    }
}
