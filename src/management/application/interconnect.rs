//! Interconnect sessions: `Connect` registers the installation's session in the hub and applies
//! its `Labels` reports until the installation ends the stream. Also end-user token lookup and
//! logout.
use super::{
    InterconnectHub,
    authentication::{digest, now},
    error,
    hub::InterconnectSession,
    new_id,
};
use crate::management::{Core, Kind, error::Error};
use crate::protocol::{CallContext, ErrorCode, MessageStream, OperationError, validation, *};
use futures_util::StreamExt;
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};

impl Core {
    /// Serve one `Connect` call. Each `Labels` message is the installation's complete set of active
    /// labels; labels it does not own are ignored. Returns when the installation ends the stream,
    /// or with the reason Core ended the session.
    pub(crate) async fn connect_session(
        &self,
        context: CallContext,
        mut input: MessageStream<Labels>,
    ) -> Result<(), OperationError> {
        let session = InterconnectSession {
            id: new_id(),
            cancel: context.cancellation.child_token(),
            terminal: Arc::new(Mutex::new(None)),
            active_hostnames: HashSet::new(),
        };
        let cancel = session.cancel.clone();
        let terminal = session.terminal.clone();
        let session_id = session.id.clone();
        let installation_id = self.open_session(&context, session).await?;
        let mut cleanup = SessionCleanup {
            core: self,
            installation_id: &installation_id,
            session_id: &session_id,
            cancel: Some(cancel.clone()),
        };
        tracing::info!(installation_id, "Interconnect session opened");
        let result = loop {
            let message = tokio::select! {
                biased;
                _ = cancel.cancelled() => break Err(error(ErrorCode::Unavailable, "call_cancelled")),
                _ = self.0.shutdown.cancelled() => {
                    break Err(error(ErrorCode::Unavailable, "service_stopped"));
                }
                message = input.next() => message,
            };
            let labels = match message {
                None => break Ok(()),
                Some(Err(cause)) => {
                    tracing::debug!(installation_id, %cause, "Interconnect session input failed");
                    break Err(error(ErrorCode::Unavailable, "connection_closed"));
                }
                Some(Ok(labels)) => labels,
            };
            if let Err(reason) = self
                .report_labels(&installation_id, &session_id, labels)
                .await
            {
                break Err(reason);
            }
        };
        self.close_session(&installation_id, &session_id).await;
        cleanup.cancel = None;
        let stopped = terminal.lock().expect("terminal lock").take();
        let result = stopped.map_or(result, Err);
        match &result {
            Ok(()) => tracing::info!(
                installation_id,
                "Interconnect session closed by installation"
            ),
            Err(e) => {
                tracing::info!(installation_id, reason = %e.reason, "Interconnect session ended")
            }
        }
        result
    }

    /// Replace any previous session of the installation.
    async fn open_session(
        &self,
        context: &CallContext,
        session: InterconnectSession,
    ) -> Result<String, OperationError> {
        let mut hub = self.0.hub.lock().await;
        let installation = self.authenticate_installation(&hub, context).await?;
        if let Some(previous) = hub.end_session(&installation.id) {
            previous.stop(error(ErrorCode::Aborted, "connection_replaced"));
        }
        hub.sessions.insert(installation.id.clone(), session);
        Ok(installation.id)
    }

    async fn report_labels(
        &self,
        installation_id: &str,
        session_id: &str,
        input: Labels,
    ) -> Result<(), OperationError> {
        let mut active = HashSet::new();
        for label in &input.labels {
            validation::label(label)?;
            active.insert(format!("{label}.{}", self.0.config.zone));
        }
        let mut hub = self.0.hub.lock().await;
        if !is_current(&hub, installation_id, session_id) {
            return Err(error(ErrorCode::Aborted, "connection_replaced"));
        }
        hub.report_active(installation_id, active);
        Ok(())
    }

    /// Remove the session unless a newer one replaced it; its routes go offline. A lost
    /// transport has already cancelled the session, so cancellation does not matter here.
    async fn close_session(&self, installation_id: &str, session_id: &str) {
        let mut hub = self.0.hub.lock().await;
        if hub
            .sessions
            .get(installation_id)
            .is_some_and(|session| session.id == session_id)
            && let Some(session) = hub.end_session(installation_id)
        {
            session.cancel.cancel();
        }
    }

    pub(crate) async fn authenticate_token(
        &self,
        context: CallContext,
        input: Token,
    ) -> Result<Authentication, OperationError> {
        let hub = self.0.hub.lock().await;
        self.authenticate_installation(&hub, &context)
            .await
            .map_err(|reason| OperationError::new(ErrorCode::Unavailable, reason.reason))?;
        self.authentication()
            .map_err(|_| error(ErrorCode::Unavailable, "authentication_unavailable"))?;
        let authentication = self
            .0
            .store
            .service_authentication(digest(&input.token), now(self))
            .await
            .map_err(|error| match error.kind() {
                Kind::Unauthenticated => OperationError::from(error),
                _ => unavailable(error),
            })?;
        let user = User {
            name: authentication.name,
            admin: authentication.admin,
        };
        let identity = match authentication.label {
            Some(label) => authentication::Identity::Mcp(McpAuthentication {
                user: Some(user),
                labels: vec![label],
            }),
            None => authentication::Identity::User(user),
        };
        let expires_at = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(authentication.expires_at as u64);
        Ok(Authentication {
            identity: Some(identity),
            expires_at: Some(expires_at.into()),
        })
    }

    pub(crate) async fn logout_token(
        &self,
        context: CallContext,
        input: Token,
    ) -> Result<(), OperationError> {
        {
            let hub = self.0.hub.lock().await;
            self.authenticate_installation(&hub, &context).await?;
        }
        self.logout(&input.token)
            .await
            .map_err(|e| error(ErrorCode::Unavailable, e.code))
    }
}

/// `Authenticate` and `Logout` answer for an end user, not the calling installation. Their
/// failures other than an invalid user token are `Unavailable`, so the installation retries.
fn unavailable(error: Error) -> OperationError {
    OperationError::new(ErrorCode::Unavailable, error.code())
}

/// HTTP/2 may drop the RPC future before its cleanup runs.
struct SessionCleanup<'a> {
    core: &'a Core,
    installation_id: &'a str,
    session_id: &'a str,
    cancel: Option<tokio_util::sync::CancellationToken>,
}

impl Drop for SessionCleanup<'_> {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
            let core = self.core.clone();
            let installation_id = self.installation_id.to_owned();
            let session_id = self.session_id.to_owned();
            self.core.spawn_task(async move {
                core.close_session(&installation_id, &session_id).await;
            });
        }
    }
}

fn is_current(hub: &InterconnectHub, installation_id: &str, session_id: &str) -> bool {
    hub.sessions
        .get(installation_id)
        .is_some_and(|session| session.id == session_id && !session.cancel.is_cancelled())
}
