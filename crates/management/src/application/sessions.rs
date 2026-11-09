//! Connect owns the client's complete activity view and ordered notifications.
use super::state::{self as runtime, *};
use crate::Core;
use futures_util::StreamExt;
use std::sync::Arc;
use tokio_stream::wrappers::ReceiverStream;
use waymark_protocol::{CallContext, ErrorCode, MessageStream, OperationError, interconnect::*};
impl Core {
    pub(crate) async fn connect_session(
        &self,
        context: CallContext,
        mut input: MessageStream<ClientEvent>,
    ) -> Result<MessageStream<ServerEvent>, OperationError> {
        let first = tokio::select! { biased;
         _=context.cancellation.cancelled()=>return Err(error(ErrorCode::Unavailable,"call_cancelled")),
         value=input.next()=>value.ok_or_else(||error(ErrorCode::InvalidArgument,"open_required"))??,
        };
        let Some(client_event::Event::Open(open)) = first.event else {
            return Err(error(ErrorCode::InvalidArgument, "open_required"));
        };
        let (sender, receiver) = tokio::sync::mpsc::channel(QUEUE);
        let cancel = context.cancellation.child_token();
        let terminal = Arc::new(std::sync::Mutex::new(None));
        let session_id = id();
        let client_id = {
            let mut state = self.0.state.lock().await;
            let client = self.authenticate_client(&context).await?;
            let session = InterconnectSession {
                id: session_id.clone(),
                sender,
                cancel: cancel.clone(),
                terminal: terminal.clone(),
                active_ids: open.active_ids.into_iter().collect(),
            };
            if let Some(old) = state.sessions.remove(&client.client_id) {
                old.stop(error(ErrorCode::Aborted, "connection_replaced"));
            }
            state.sessions.insert(client.client_id.clone(), session);
            let registrations: Vec<_> = state
                .registrations
                .values()
                .filter(|d| d.route.client_id == client.client_id)
                .cloned()
                .collect();
            for registration in &registrations {
                if active(&state, registration) {
                    *state
                        .activations
                        .entry(registration.route.id.clone())
                        .or_default() += 1;
                }
            }
            state.sessions[&client.client_id].send(server_event::Event::State(
                waymark_protocol::State {
                    routes: registrations.into_iter().map(|d| d.route).collect(),
                },
            ));
            client.client_id
        };
        let weak = Arc::downgrade(&self.0);
        let task_cancel = cancel.clone();
        let task_client = client_id.clone();
        let shutdown = self.0.shutdown.clone();
        self.spawn_task(async move {
   let result=async {
    loop {
     let message=tokio::select! { biased; _=task_cancel.cancelled()=>break, _=shutdown.cancelled()=>break, message=input.next()=>match message { Some(m)=>m?,None=>break } };
     let Some(inner)=weak.upgrade() else { return Ok(()); };
     let service=Core(inner);
     let mut state=service.0.state.lock().await;
     if task_cancel.is_cancelled()||state.sessions.get(&task_client).is_none_or(|s|s.id!=session_id) { break; }
     match message.event {
      Some(client_event::Event::Activity(activity))=> {
       let registration=state.registrations.get(&activity.id).filter(|d|d.route.client_id==task_client).cloned().ok_or_else(||error(ErrorCode::NotFound,"route_unknown"))?;
       let was=active(&state,&registration);
       let session=state.sessions.get_mut(&task_client).expect("current session");
       if activity.active { session.active_ids.insert(activity.id.clone()); } else { session.active_ids.remove(&activity.id); }
       if !was&&activity.active { *state.activations.entry(activity.id.clone()).or_default()+=1; }
      }
      _=>return Err(error(ErrorCode::InvalidArgument,"activity_required")),
     }
    }
    Ok::<(),OperationError>(())
   }.await;
   if let Some(inner)=weak.upgrade() {
    let service=Core(inner);
    let mut state=service.0.state.lock().await;
    if let Some(session)=state.sessions.get(&task_client).filter(|s|s.id==session_id) {
     if let Err(reason)=result { session.stop(reason); } else { session.cancel.cancel(); }
     state.sessions.remove(&task_client);

    }
   }
  });
        let guard = cancel.clone().drop_guard();
        Ok(Box::pin(futures_util::stream::unfold(
            (
                ReceiverStream::new(receiver),
                cancel,
                terminal,
                guard,
                false,
            ),
            |(mut input, cancel, terminal, guard, ended)| async move {
                if ended {
                    return None;
                }
                let next = tokio::select! {biased; _=cancel.cancelled()=>terminal.lock().expect("terminal lock").take().map(Err), v=input.next()=>v};
                let ended = next.as_ref().is_some_and(Result::is_err);
                next.map(|v| (v, (input, cancel, terminal, guard, ended)))
            },
        )))
    }
    pub(crate) fn notify_authentication(state: &mut runtime::State) {
        for session in state.sessions.values() {
            session.send(server_event::Event::AuthenticationChanged(()));
        }
    }
    pub(crate) async fn authenticate_token(
        &self,
        context: CallContext,
        input: SsoToken,
    ) -> Result<Authentication, OperationError> {
        let _state = self.0.state.lock().await;
        self.authenticate_client(&context).await?;
        self.authentication()
            .map_err(|_| error(ErrorCode::Unavailable, "authentication_unavailable"))?;
        let at = super::authentication::now(self);
        self.0
            .store
            .with_authentication(at, |s| {
                let hash = super::authentication::digest(&input.token);
                let session = s
                    .browser_session
                    .values()
                    .find(|v| v.token_hash == hash && !v.revoked && v.expires_at > at)
                    .ok_or_else(|| crate::authentication::AuthError::new(401, "session_invalid"))?;
                let user = s
                    .accounts
                    .get(&session.user_id)
                    .filter(|u| u.enabled)
                    .ok_or_else(|| crate::authentication::AuthError::new(401, "session_invalid"))?;
                Ok(Authentication {
                    identity: Some(authentication::Identity::User(waymark_protocol::User {
                        id: user.user_id.clone(),
                        name: user.name.clone(),
                        admin: user.admin,
                    })),
                    expires_at: Some(
                        (std::time::UNIX_EPOCH
                            + std::time::Duration::from_secs(session.expires_at as u64))
                        .into(),
                    ),
                    cache_ttl_ms: 1000,
                })
            })
            .await
            .map_err(|e| {
                error(
                    if e.status == 401 {
                        ErrorCode::Unauthenticated
                    } else {
                        ErrorCode::Unavailable
                    },
                    e.code,
                )
            })
    }
    pub(crate) async fn logout_token(
        &self,
        context: CallContext,
        input: SsoToken,
    ) -> Result<(), OperationError> {
        {
            let _state = self.0.state.lock().await;
            self.authenticate_client(&context).await?;
        }
        self.logout(&input.token)
            .await
            .map_err(|e| error(ErrorCode::Unavailable, e.code))
    }
}
