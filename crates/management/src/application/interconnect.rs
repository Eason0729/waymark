//! Interconnect sessions: `connect` registers the client's session in the hub, receives its
//! activity reports, and streams ordered notifications back. Also end-user token lookup and logout.
use super::{
    CoreContext, InterconnectHub,
    authentication::{digest, now},
    error,
    hub::{InterconnectSession, NOTIFICATION_QUEUE},
    new_id,
};
use crate::{Core, authentication::AuthError};
use futures_util::StreamExt;
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use waymark_protocol::{CallContext, ErrorCode, MessageStream, OperationError, interconnect::*};

type TerminalError = Arc<Mutex<Option<OperationError>>>;

impl Core {
    pub(crate) async fn connect_session(
        &self,
        context: CallContext,
        mut input: MessageStream<ClientEvent>,
    ) -> Result<MessageStream<ServerEvent>, OperationError> {
        let open = receive_open(&context, &mut input).await?;
        let (sender, receiver) = mpsc::channel(NOTIFICATION_QUEUE);
        let session = InterconnectSession {
            id: new_id(),
            sender,
            cancel: context.cancellation.child_token(),
            terminal: Arc::new(Mutex::new(None)),
            active_ids: open.active_ids.into_iter().collect(),
        };
        let cancel = session.cancel.clone();
        let terminal = session.terminal.clone();
        let session_id = session.id.clone();
        let client_id = self.open_session(&context, session).await?;
        let receiver_task = ActivityReceiver {
            core: Arc::downgrade(&self.0),
            client_id,
            session_id,
            cancel: cancel.clone(),
            shutdown: self.0.shutdown.clone(),
            input,
        };
        self.spawn_task(receiver_task.run());
        Ok(notification_stream(receiver, cancel, terminal))
    }

    /// Replace any previous session of the client and send it the client's current routes.
    async fn open_session(
        &self,
        context: &CallContext,
        session: InterconnectSession,
    ) -> Result<String, OperationError> {
        let mut hub = self.0.hub.lock().await;
        let client = self.authenticate_client(context).await?;
        if let Some(previous) = hub.sessions.remove(&client.client_id) {
            for id in previous.active_ids.difference(&session.active_ids) {
                hub.record_offline(id);
            }
            previous.stop(error(ErrorCode::Aborted, "connection_replaced"));
        }
        hub.sessions.insert(client.client_id.clone(), session);
        let registrations: Vec<_> = hub
            .registrations
            .values()
            .filter(|registration| registration.route.client_id == client.client_id)
            .cloned()
            .collect();
        for registration in &registrations {
            if hub.is_active(registration) {
                hub.record_activation(&registration.route.id);
            }
        }
        let routes = registrations.into_iter().map(|r| r.route).collect();
        hub.notify_client(
            &client.client_id,
            server_event::Event::State(waymark_protocol::State { routes }),
        );
        Ok(client.client_id)
    }

    pub(crate) async fn authenticate_token(
        &self,
        context: CallContext,
        input: Token,
    ) -> Result<Authentication, OperationError> {
        let _hub = self.0.hub.lock().await;
        self.authenticate_client(&context).await?;
        self.authentication()
            .map_err(|_| error(ErrorCode::Unavailable, "authentication_unavailable"))?;
        let at = now(self);
        let hash = digest(&input.token);
        self.0
            .store
            .transact_authentication(at, |snapshot| {
                if let Some(session) = snapshot
                    .browser_sessions
                    .values()
                    .find(|session| session.token_hash == hash && session.is_valid(at))
                {
                    let account = snapshot
                        .accounts
                        .get(&session.user_id)
                        .filter(|account| account.enabled)
                        .ok_or_else(|| AuthError::new(401, "token_invalid"))?;
                    return Ok(sso_authentication(account, session.expires_at));
                }
                oauth_authentication(snapshot, &data_encoding::HEXLOWER.encode(&hash), at)
            })
            .await
            .map_err(|e| {
                let code = if e.status == 401 {
                    ErrorCode::Unauthenticated
                } else {
                    ErrorCode::Unavailable
                };
                error(code, e.code)
            })
    }

    pub(crate) async fn logout_token(
        &self,
        context: CallContext,
        input: Token,
    ) -> Result<(), OperationError> {
        {
            let _hub = self.0.hub.lock().await;
            self.authenticate_client(&context).await?;
        }
        self.logout(&input.token)
            .await
            .map_err(|e| error(ErrorCode::Unavailable, e.code))
    }
}

fn sso_authentication(account: &crate::persistence::Account, expires_at: i64) -> Authentication {
    let user = waymark_protocol::User {
        id: account.user_id.clone(),
        name: account.name.clone(),
        admin: account.admin,
    };
    let expires_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(expires_at as u64);
    Authentication {
        identity: Some(authentication::Identity::User(user)),
        expires_at: Some(expires_at.into()),
        cache_ttl_ms: 1000,
    }
}

fn oauth_authentication(
    snapshot: &crate::persistence::AuthenticationSnapshot,
    id: &str,
    at: i64,
) -> crate::authentication::AuthResult<Authentication> {
    let invalid = || AuthError::new(401, "token_invalid");
    let token = snapshot
        .oauth_access_tokens
        .get(id)
        .filter(|token| !token.revoked && token.expires_at > at)
        .ok_or_else(invalid)?;
    let approval = snapshot
        .oauth_approvals
        .get(&token.approval_id)
        .filter(|approval| {
            !approval.revoked && approval.expires_at.is_none_or(|expiry| expiry > at)
        })
        .ok_or_else(invalid)?;
    let account = snapshot
        .accounts
        .get(&approval.user_id)
        .filter(|account| account.enabled)
        .ok_or_else(invalid)?;
    let mut authentication = sso_authentication(account, token.expires_at);
    let Some(authentication::Identity::User(user)) = authentication.identity.take() else {
        unreachable!()
    };
    authentication.identity = Some(authentication::Identity::Mcp(McpAuthentication {
        user: Some(user),
        service_addresses: vec![approval.service_address.clone()],
    }));
    Ok(authentication)
}

/// The first client event must be `Open`.
async fn receive_open(
    context: &CallContext,
    input: &mut MessageStream<ClientEvent>,
) -> Result<Open, OperationError> {
    let open_required = || error(ErrorCode::InvalidArgument, "open_required");
    let first = tokio::select! {
        biased;
        _ = context.cancellation.cancelled() => {
            return Err(error(ErrorCode::Unavailable, "call_cancelled"));
        }
        first = input.next() => first.ok_or_else(open_required)??,
    };
    match first.event {
        Some(client_event::Event::Open(open)) => Ok(open),
        _ => Err(open_required()),
    }
}

/// Stream queued notifications until the session is cancelled, then its terminal error, if any.
fn notification_stream(
    receiver: mpsc::Receiver<Result<ServerEvent, OperationError>>,
    cancel: CancellationToken,
    terminal: TerminalError,
) -> MessageStream<ServerEvent> {
    // Dropping the stream cancels the session.
    let guard = cancel.clone().drop_guard();
    let initial = (
        ReceiverStream::new(receiver),
        cancel,
        terminal,
        guard,
        false,
    );
    Box::pin(futures_util::stream::unfold(
        initial,
        |(mut receiver, cancel, terminal, guard, ended)| async move {
            if ended {
                return None;
            }
            let next = tokio::select! {
                biased;
                _ = cancel.cancelled() => terminal.lock().expect("terminal lock").take().map(Err),
                next = receiver.next() => next,
            };
            let ended = next.as_ref().is_some_and(Result::is_err);
            next.map(|next| (next, (receiver, cancel, terminal, guard, ended)))
        },
    ))
}

/// Supervised task that applies a session's `Activity` reports to the hub.
struct ActivityReceiver {
    /// Weak, so an idle session does not keep Core alive.
    core: Weak<CoreContext>,
    client_id: String,
    session_id: String,
    cancel: CancellationToken,
    shutdown: CancellationToken,
    input: MessageStream<ClientEvent>,
}

impl ActivityReceiver {
    async fn run(mut self) {
        let result = self.receive_all().await;
        self.close(result).await;
    }

    async fn receive_all(&mut self) -> Result<(), OperationError> {
        loop {
            let message = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Ok(()),
                _ = self.shutdown.cancelled() => return Ok(()),
                message = self.input.next() => message,
            };
            let Some(message) = message else {
                return Ok(());
            };
            let message = message?;
            let Some(context) = self.core.upgrade() else {
                return Ok(());
            };
            let mut hub = context.hub.lock().await;
            if !self.is_current(&hub) {
                return Ok(());
            }
            let Some(client_event::Event::Activity(activity)) = message.event else {
                return Err(error(ErrorCode::InvalidArgument, "activity_required"));
            };
            self.apply(&mut hub, activity)?;
        }
    }

    fn is_current(&self, hub: &InterconnectHub) -> bool {
        !self.cancel.is_cancelled()
            && hub
                .sessions
                .get(&self.client_id)
                .is_some_and(|session| session.id == self.session_id)
    }

    fn apply(&self, hub: &mut InterconnectHub, activity: Activity) -> Result<(), OperationError> {
        let registration = hub
            .registrations
            .get(&activity.id)
            .filter(|registration| registration.route.client_id == self.client_id)
            .cloned()
            .ok_or_else(|| error(ErrorCode::NotFound, "route_unknown"))?;
        let was_active = hub.is_active(&registration);
        let session = hub
            .sessions
            .get_mut(&self.client_id)
            .expect("current session");
        if activity.active {
            session.active_ids.insert(activity.id.clone());
        } else {
            session.active_ids.remove(&activity.id);
        }
        if !was_active && activity.active {
            hub.record_activation(&activity.id);
        }
        if was_active && !activity.active {
            hub.record_offline(&activity.id);
        }
        Ok(())
    }

    /// Remove the session if it is still current: stop it with the error, or cancel it.
    async fn close(self, result: Result<(), OperationError>) {
        let Some(context) = self.core.upgrade() else {
            return;
        };
        let mut hub = context.hub.lock().await;
        let Some(session) = hub
            .sessions
            .get(&self.client_id)
            .filter(|session| session.id == self.session_id)
        else {
            return;
        };
        match result {
            Err(reason) => session.stop(reason),
            Ok(()) => session.cancel.cancel(),
        }
        let active_ids = session.active_ids.clone();
        for id in active_ids {
            hub.record_offline(&id);
        }
        hub.sessions.remove(&self.client_id);
    }
}
