//! Interconnect hub: the registrations Core serves and each client's live Interconnect session.
//! Core holds the hub's mutex to order a write with the notifications that follow it.
use crate::persistence::Registration;
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};
use tokio::{sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;
use waymark_protocol::{ErrorCode, OperationError, ServerEvent, server_event};

/// Notifications buffered per session before the session is closed as overflowed.
pub(crate) const NOTIFICATION_QUEUE: usize = 64;

pub(crate) struct InterconnectSession {
    pub id: String,
    pub sender: mpsc::Sender<Result<ServerEvent, OperationError>>,
    pub cancel: CancellationToken,
    pub terminal: Arc<std::sync::Mutex<Option<OperationError>>>,
    pub active_ids: HashSet<String>,
}
impl InterconnectSession {
    pub fn stop(&self, error: OperationError) {
        *self.terminal.lock().expect("terminal lock") = Some(error);
        self.cancel.cancel();
    }
    pub fn send(&self, event: server_event::Event) {
        let sent = self.sender.try_send(Ok(ServerEvent { event: Some(event) }));
        if sent.is_err() {
            self.stop(super::error(
                ErrorCode::ResourceExhausted,
                "notification_overflow",
            ));
        }
    }
}

pub(crate) struct InterconnectHub {
    /// Registrations by route ID, mirrored from persistence.
    pub registrations: BTreeMap<String, Registration>,
    /// The current Interconnect session of each client, by client ID.
    pub sessions: BTreeMap<String, InterconnectSession>,
    pub authentication_version: u64,
    pub offline_since: BTreeMap<String, Instant>,
}
impl InterconnectHub {
    pub fn new(registrations: BTreeMap<String, Registration>, authentication_version: u64) -> Self {
        // Retained routes get a full guard window after restart.
        let offline_since = registrations
            .keys()
            .map(|id| (id.clone(), Instant::now()))
            .collect();
        Self {
            registrations,
            sessions: BTreeMap::new(),
            authentication_version,
            offline_since,
        }
    }

    /// A registration is active when its client's current session reports the route active.
    pub fn is_active(&self, registration: &Registration) -> bool {
        let route = &registration.route;
        self.sessions
            .get(&route.client_id)
            .filter(|session| !session.cancel.is_cancelled())
            .is_some_and(|session| session.active_ids.contains(&route.id))
    }

    pub fn record_activation(&mut self, route_id: &str) {
        self.offline_since.remove(route_id);
    }

    pub fn record_offline(&mut self, route_id: &str) {
        self.offline_since
            .insert(route_id.to_owned(), Instant::now());
    }

    pub fn recently_online(&self, route_id: &str) -> bool {
        self.offline_since
            .get(route_id)
            .is_none_or(|since| since.elapsed() < std::time::Duration::from_secs(3))
    }

    pub fn notify_client(&self, client_id: &str, event: server_event::Event) {
        if let Some(session) = self.sessions.get(client_id) {
            session.send(event);
        }
    }

    /// Publish a newer authentication version and send `authentication_changed` to every client.
    pub fn publish_authentication_version(&mut self, version: u64) {
        if version <= self.authentication_version {
            return;
        }
        self.authentication_version = version;
        for session in self.sessions.values() {
            session.send(server_event::Event::AuthenticationChanged(()));
        }
    }
}
