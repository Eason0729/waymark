//! Interconnect hub: the routes Core serves and each installation's live `Connect` session.
//! Core holds the hub's mutex to order a route write with the activity it depends on.
use crate::management::domain::installation::Installation;
use crate::management::error::Error;
use crate::management::persistence::RouteRecord;
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// A deletion waits until a route or an installation has been offline this long.
pub(super) const OFFLINE_BEFORE_DELETION: std::time::Duration = std::time::Duration::from_secs(3);

pub(crate) struct InterconnectSession {
    pub id: String,
    pub cancel: CancellationToken,
    /// The error `Connect` returns when Core ends the session.
    pub terminal: Arc<std::sync::Mutex<Option<Error>>>,
    /// Hostnames of the labels in the installation's latest `Labels` report.
    pub active_hostnames: HashSet<String>,
}
impl InterconnectSession {
    pub fn stop(&self, error: Error) {
        *self.terminal.lock().expect("terminal lock") = Some(error);
        self.cancel.cancel();
    }
}

pub(crate) struct InterconnectConnection {
    pub installation: Installation,
    pub cancel: CancellationToken,
    pub expires_at: Option<i64>,
}

pub(crate) struct InterconnectHub {
    /// Routes by route ID, mirrored from persistence.
    pub routes: BTreeMap<String, RouteRecord>,
    /// The current Interconnect session of each installation, by installation ID.
    pub sessions: BTreeMap<String, InterconnectSession>,
    pub connections: BTreeMap<String, InterconnectConnection>,
    pub offline_since: BTreeMap<String, Instant>,
    /// When each installation's latest session ended, by installation ID.
    pub disconnected_since: BTreeMap<String, Instant>,
    /// An installation with no session since then counts as disconnected since then.
    started_at: Instant,
}
impl InterconnectHub {
    pub fn new(routes: BTreeMap<String, RouteRecord>) -> Self {
        // Retained routes get a full offline window after restart.
        let offline_since = routes
            .keys()
            .map(|id| (id.clone(), Instant::now()))
            .collect();
        Self {
            routes,
            sessions: BTreeMap::new(),
            connections: BTreeMap::new(),
            offline_since,
            disconnected_since: BTreeMap::new(),
            started_at: Instant::now(),
        }
    }

    /// A route is active when its installation's current session reports its label.
    pub fn is_active(&self, route: &RouteRecord) -> bool {
        self.sessions
            .get(&route.installation_id)
            .filter(|session| !session.cancel.is_cancelled())
            .is_some_and(|session| session.active_hostnames.contains(&route.hostname))
    }

    pub fn route_by_hostname(&self, hostname: &str) -> Option<&RouteRecord> {
        self.routes
            .values()
            .find(|route| route.hostname == hostname)
    }

    /// Replace the installation's active hostnames.
    pub fn report_active(&mut self, installation_id: &str, active: HashSet<String>) {
        let Some(session) = self.sessions.get_mut(installation_id) else {
            return;
        };
        let previous = std::mem::replace(&mut session.active_hostnames, active.clone());
        self.record_transitions(installation_id, &previous, &active);
    }

    /// Remove the installation's session; its routes go offline.
    pub fn end_session(&mut self, installation_id: &str) -> Option<InterconnectSession> {
        let session = self.sessions.remove(installation_id)?;
        self.disconnected_since
            .insert(installation_id.to_owned(), Instant::now());
        self.record_transitions(installation_id, &session.active_hostnames, &HashSet::new());
        Some(session)
    }

    /// Record when each of the installation's routes went online or offline.
    fn record_transitions(
        &mut self,
        installation_id: &str,
        previous: &HashSet<String>,
        active: &HashSet<String>,
    ) {
        let owned = self
            .routes
            .values()
            .filter(|route| route.installation_id == installation_id);
        for route in owned {
            let was = previous.contains(&route.hostname);
            let is = active.contains(&route.hostname);
            if is {
                self.offline_since.remove(&route.id);
            } else if was {
                self.offline_since.insert(route.id.clone(), Instant::now());
            }
        }
    }

    pub fn recently_online(&self, route_id: &str) -> bool {
        self.offline_since
            .get(route_id)
            .is_none_or(|since| since.elapsed() < OFFLINE_BEFORE_DELETION)
    }

    /// Remote installations are connected while their authenticated WebSocket is live.
    /// Core's in-process installation represents its connection with the reporting stream.
    pub fn is_connected(&self, installation_id: &str) -> bool {
        self.connections
            .get(installation_id)
            .is_some_and(|c| !c.cancel.is_cancelled())
            || self
                .sessions
                .get(installation_id)
                .is_some_and(|s| !s.cancel.is_cancelled())
    }

    pub fn open_connection(&mut self, connection: InterconnectConnection) {
        let installation_id = connection.installation.id.clone();
        if let Some(previous) = self.connections.insert(installation_id.clone(), connection) {
            previous.cancel.cancel();
            self.end_session(&installation_id);
        }
    }

    pub fn end_connection(&mut self, installation_id: &str, token: &CancellationToken) {
        if self
            .connections
            .get(installation_id)
            .is_none_or(|c| c.cancel != *token)
        {
            return;
        }
        self.connections.remove(installation_id);
        self.end_session(installation_id);
        self.disconnected_since
            .insert(installation_id.to_owned(), Instant::now());
    }

    pub fn close_connections(&self, installation_id: &str) {
        if let Some(connection) = self.connections.get(installation_id) {
            connection.cancel.cancel();
        }
    }

    /// A session that is still closing counts as connected within the window.
    pub fn recently_connected(&self, installation_id: &str) -> bool {
        self.sessions.contains_key(installation_id)
            || self.connections.contains_key(installation_id)
            || self
                .disconnected_since
                .get(installation_id)
                .unwrap_or(&self.started_at)
                .elapsed()
                < OFFLINE_BEFORE_DELETION
    }
}
