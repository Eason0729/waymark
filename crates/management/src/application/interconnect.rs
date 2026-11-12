//! Interconnect sessions: `Connect` registers the client's session in the hub and applies its
//! `Labels` reports until the client ends the stream. Also end-user token lookup and logout.
use super::{
    InterconnectHub,
    authentication::{digest, now},
    error,
    hub::InterconnectSession,
    new_id,
};
use crate::{Core, authentication::AuthError};
use futures_util::StreamExt;
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};
use waymark_protocol::{
    CallContext, ErrorCode, MessageStream, OperationError, interconnect::*, validation,
};

impl Core {
    /// Serve one `Connect` call. Each `Labels` message is the client's complete set of active
    /// labels; labels it does not own are ignored. Returns when the client ends the stream, or
    /// with the reason Core ended the session.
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
        let client_id = self.open_session(&context, session).await?;
        tracing::info!(client_id, "Interconnect session opened");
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
                Some(Err(reason)) => break Err(reason),
                Some(Ok(labels)) => labels,
            };
            if let Err(reason) = self.report_labels(&client_id, &session_id, labels).await {
                break Err(reason);
            }
        };
        self.close_session(&client_id, &session_id).await;
        let stopped = terminal.lock().expect("terminal lock").take();
        let result = stopped.map_or(result, Err);
        match &result {
            Ok(()) => tracing::info!(client_id, "Interconnect session closed by client"),
            Err(e) => tracing::info!(client_id, reason = %e.reason, "Interconnect session ended"),
        }
        result
    }

    /// Replace any previous session of the client.
    async fn open_session(
        &self,
        context: &CallContext,
        session: InterconnectSession,
    ) -> Result<String, OperationError> {
        let mut hub = self.0.hub.lock().await;
        let client = self.authenticate_client(context).await?;
        if let Some(previous) = hub.end_session(&client.client_id) {
            previous.stop(error(ErrorCode::Aborted, "connection_replaced"));
        }
        hub.sessions.insert(client.client_id.clone(), session);
        Ok(client.client_id)
    }

    async fn report_labels(
        &self,
        client_id: &str,
        session_id: &str,
        input: Labels,
    ) -> Result<(), OperationError> {
        let mut active = HashSet::new();
        for label in &input.labels {
            validation::label(label)?;
            active.insert(format!("{label}.{}", self.0.config.zone));
        }
        let mut hub = self.0.hub.lock().await;
        if !is_current(&hub, client_id, session_id) {
            return Err(error(ErrorCode::Aborted, "connection_replaced"));
        }
        hub.report_active(client_id, active);
        Ok(())
    }

    /// Remove the session unless a newer one replaced it; its routes go offline. A lost
    /// transport has already cancelled the session, so cancellation does not matter here.
    async fn close_session(&self, client_id: &str, session_id: &str) {
        let mut hub = self.0.hub.lock().await;
        if hub
            .sessions
            .get(client_id)
            .is_some_and(|session| session.id == session_id)
            && let Some(session) = hub.end_session(client_id)
        {
            session.cancel.cancel();
        }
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
        name: account.name.clone(),
        admin: account.admin,
    };
    let expires_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(expires_at as u64);
    Authentication {
        identity: Some(authentication::Identity::User(user)),
        expires_at: Some(expires_at.into()),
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
        label: vec![approval.label.clone()],
    }));
    Ok(authentication)
}

fn is_current(hub: &InterconnectHub, client_id: &str, session_id: &str) -> bool {
    hub.sessions
        .get(client_id)
        .is_some_and(|session| session.id == session_id && !session.cancel.is_cancelled())
}
