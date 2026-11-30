//! Interconnect hub: the routes Core serves and each installation's live `Connect` session.
//! Core holds the hub's mutex to order a route write with the activity it depends on.
use crate::management::domain::{installation::Installation, route::Route};
use crate::management::error::Error;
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
    pub routes: BTreeMap<String, Route>,
    /// The current Interconnect session of each installation, by installation ID.
    pub sessions: BTreeMap<String, InterconnectSession>,
    pub connections: BTreeMap<String, InterconnectConnection>,
    /// When an installation's session last stopped reporting a hostname, by installation ID and
    /// hostname. Entries older than `OFFLINE_BEFORE_DELETION` are dropped.
    offline_since: BTreeMap<(String, String), Instant>,
    /// When each installation's latest session ended, by installation ID.
    pub disconnected_since: BTreeMap<String, Instant>,
    /// IDs of the routes stored when Core started.
    retained_routes: HashSet<String>,
    /// Retained routes and installations count as offline since then, so they get a full
    /// offline window after restart.
    started_at: Instant,
}
impl InterconnectHub {
    pub fn new(routes: BTreeMap<String, Route>) -> Self {
        let retained_routes = routes.keys().cloned().collect();
        Self {
            routes,
            sessions: BTreeMap::new(),
            connections: BTreeMap::new(),
            offline_since: BTreeMap::new(),
            disconnected_since: BTreeMap::new(),
            retained_routes,
            started_at: Instant::now(),
        }
    }

    /// A route is active when its installation's current session reports its label.
    pub fn is_active(&self, route: &Route) -> bool {
        self.sessions
            .get(&route.installation_id)
            .filter(|session| !session.cancel.is_cancelled())
            .is_some_and(|session| session.active_hostnames.contains(&route.hostname))
    }

    pub fn route_by_hostname(&self, hostname: &str) -> Option<&Route> {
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
        self.went_offline(installation_id, previous.difference(&active));
    }

    /// Remove the installation's session; its routes go offline.
    pub fn end_session(&mut self, installation_id: &str) -> Option<InterconnectSession> {
        let session = self.sessions.remove(installation_id)?;
        self.disconnected_since
            .insert(installation_id.to_owned(), Instant::now());
        self.went_offline(installation_id, session.active_hostnames.iter());
        Some(session)
    }

    fn went_offline<'a>(
        &mut self,
        installation_id: &str,
        hostnames: impl Iterator<Item = &'a String>,
    ) {
        let now = Instant::now();
        self.offline_since
            .retain(|_, since| now.duration_since(*since) < OFFLINE_BEFORE_DELETION);
        for hostname in hostnames {
            self.offline_since
                .insert((installation_id.to_owned(), hostname.clone()), now);
        }
    }

    /// A route is recently online while its installation's session, even a closing one,
    /// reports it, and for `OFFLINE_BEFORE_DELETION` after that.
    pub fn recently_online(&self, route: &Route) -> bool {
        let reported = self
            .sessions
            .get(&route.installation_id)
            .is_some_and(|session| session.active_hostnames.contains(&route.hostname));
        let key = (route.installation_id.clone(), route.hostname.clone());
        let offline_since = self.offline_since.get(&key).or(self
            .retained_routes
            .contains(&route.id)
            .then_some(&self.started_at));
        reported || offline_since.is_some_and(|since| since.elapsed() < OFFLINE_BEFORE_DELETION)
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
