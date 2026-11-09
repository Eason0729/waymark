use crate::persistence::Registration;
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use waymark_protocol::{ErrorCode, OperationError, ServerEvent, server_event};
pub(crate) const QUEUE: usize = 64;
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
        if self
            .sender
            .try_send(Ok(ServerEvent { event: Some(event) }))
            .is_err()
        {
            self.stop(error(ErrorCode::ResourceExhausted, "notification_overflow"));
        }
    }
}
pub(crate) struct State {
    pub registrations: BTreeMap<String, Registration>,
    pub sessions: BTreeMap<String, InterconnectSession>,
    pub authentication_version: u64,
    // Increment on every activation so an active/inactive cycle cancels pending deletion.
    pub activations: BTreeMap<String, u64>,
}
pub(crate) fn active(state: &State, registration: &Registration) -> bool {
    let route = &registration.route;
    state
        .sessions
        .get(&route.client_id)
        .filter(|s| !s.cancel.is_cancelled())
        .is_some_and(|s| s.active_ids.contains(&route.id))
}
pub(crate) fn error(code: ErrorCode, reason: &str) -> OperationError {
    OperationError::new(code, reason)
}
pub(crate) fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}
