//! Installation confirmation and administrator decisions in the account transaction.
use super::super::{
    authentication::{
        digest, history_id, keyed_digest, now, recover, sealed, timestamp, token, unsealed,
    },
    browser::acting,
    state::id,
};
use crate::{
    Core,
    authentication::{AuthError, AuthResult, InstallationDetails},
    persistence::{Account, AuthenticationState, DashboardMutation, InstallationRequest},
};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn administrator<'a>(
    state: &'a AuthenticationState,
    session: &str,
    at: i64,
) -> AuthResult<&'a Account> {
    let actor = acting(state, session, at)?;
    if !actor.admin {
        return Err(AuthError::new(403, "administrator_required"));
    }
    Ok(actor)
}
fn details(
    request: &InstallationRequest,
    client: Option<&crate::persistence::Installation>,
) -> InstallationDetails {
    InstallationDetails {
        id: request.id.clone(),
        name: request.name.clone(),
        created_at: Some(timestamp(request.created_at)),
        expires_at: Some(timestamp(request.expires_at)),
        approved: request.approve,
        client_id: request.confirmation.as_ref().map(|_| request.id.clone()),
        approved_at: request
            .decided_at
            .filter(|_| request.approve == Some(true))
            .map(timestamp),
        revoked: client.map(|client| client.revoked),
    }
}
fn client_details(client: &crate::persistence::Installation) -> InstallationDetails {
    InstallationDetails {
        id: client.client_id.clone(),
        name: Some(client.display_name.clone()),
        client_id: Some(client.client_id.clone()),
        approved: Some(true),
        approved_at: client
            .approved_at
            .map(|at| timestamp(prost_types::Timestamp::from(at).seconds)),
        revoked: Some(client.revoked),
        created_at: None,
        expires_at: None,
    }
}

impl Core {
    pub async fn install(&self) -> AuthResult<Value> {
        let auth = self.authentication()?;
        let _guard = self.0.state.lock().await;
        self.ensure_running()?;
        let at = now(self);
        let secret = Zeroizing::new(token());
        let request = InstallationRequest {
            id: id(),
            name: None,
            token_hash: digest(&secret),
            created_at: at,
            expires_at: at + auth.config.installation_lifetime.as_secs() as i64,
            approve: None,
            decided_at: None,
            refresh_token_hash: None,
            confirmation: None,
        };
        self.0.store.with_authentication(at, |state| {
            if state.installation_requests.len() >= auth.config.maximum_records { return Err(AuthError::new(429, "installation_limit")); }
            let result = json!({"id":request.id,"installation_token":secret.as_str(),"url":format!("https://{}/approve?id={}",self.0.config.hostname,request.id),"expires_at":timestamp(request.expires_at)});
            state.installation_requests.insert(request.id.clone(), request);
            Ok(result)
        }).await
    }

    pub async fn decide_installation(
        &self,
        session: &str,
        installation_id: &str,
        approve: bool,
        name: Option<&str>,
        request_id: &str,
    ) -> AuthResult<()> {
        let auth = self.authentication()?;
        if request_id.is_empty() || request_id.len() > 200 {
            return Err(AuthError::new(400, "request_id_invalid"));
        }
        let name = match (approve, name) {
            (true, Some(name)) => {
                let name = name.trim();
                if name.is_empty()
                    || name.chars().count() > 200
                    || name.chars().any(char::is_control)
                {
                    return Err(AuthError::new(400, "installation_name_invalid"));
                }
                Some(name.to_owned())
            }
            (false, None) => None,
            _ => return Err(AuthError::new(400, "installation_name_invalid")),
        };
        let fingerprint = keyed_digest(
            &auth.config,
            &serde_json::to_vec(&("installation_decision", installation_id, approve, &name))
                .map_err(|_| AuthError::unavailable())?,
        );
        let _guard = self.0.state.lock().await;
        let at = now(self);
        self.0
            .store
            .with_authentication(at, |state| {
                let actor = administrator(state, session, at)?.clone();
                if recover(state, &actor, request_id, &fingerprint, &auth.config, at)?.is_some() {
                    return Ok(());
                }
                let request = state
                    .installation_requests
                    .get_mut(installation_id)
                    .ok_or_else(|| AuthError::new(404, "installation_unknown"))?;
                if request
                    .approve
                    .is_some_and(|previous| previous != approve || request.name != name)
                {
                    return Err(AuthError::new(409, "installation_decided"));
                }
                if request.approve.is_none() {
                    request.approve = Some(approve);
                    request.name = name.clone();
                    request.decided_at = Some(at);
                }
                let key = history_id(&actor.user_id, request_id);
                let result = sealed(&auth.config, &key, b"null")?;
                state.dashboard_mutation.insert(
                    key.clone(),
                    DashboardMutation {
                        id: key,
                        actor_id: actor.user_id,
                        input_hash: fingerprint.clone(),
                        result,
                        expires_at: at + 86400,
                        enrollment_id: None,
                        recovery_set: None,
                    },
                );
                if state.dashboard_mutation.len() > auth.config.maximum_records {
                    return Err(AuthError::new(429, "authentication_limit"));
                }
                Ok(())
            })
            .await
    }

    /// An installation token recovers the same confirmation only until its advertised deadline.
    pub async fn confirm_installation(
        &self,
        installation_token: &str,
    ) -> AuthResult<Option<Value>> {
        let auth = self.authentication()?;
        let _guard = self.0.state.lock().await;
        let at = now(self);
        let hash = digest(installation_token);
        self.0
            .store
            .with_authentication(at, |state| {
                let request = state
                    .installation_requests
                    .values_mut()
                    .find(|r| bool::from(r.token_hash.ct_eq(&hash)))
                    .ok_or_else(|| AuthError::new(410, "installation_unavailable"))?;
                if state
                    .clients
                    .get(&request.id)
                    .is_some_and(|client| client.revoked)
                {
                    return Err(AuthError::new(403, "installation_revoked"));
                }
                match request.approve {
                    None => return Ok(None),
                    Some(false) => return Err(AuthError::new(403, "installation_denied")),
                    Some(true) => (),
                }
                let context = format!("installation_confirmation:{}", request.id);
                if let Some(result) = &request.confirmation {
                    return serde_json::from_slice(&unsealed(&auth.config, &context, result)?)
                        .map(Some)
                        .map_err(|_| AuthError::unavailable());
                }
                if state.clients.contains_key(&request.id) {
                    return Err(AuthError::unavailable());
                }
                let refresh = Zeroizing::new(token());
                let result = json!({"client_id":request.id,"refresh_token":refresh.as_str()});
                let encoded = Zeroizing::new(
                    serde_json::to_vec(&result).map_err(|_| AuthError::unavailable())?,
                );
                request.refresh_token_hash = Some(digest(&refresh));
                request.confirmation = Some(sealed(&auth.config, &context, &encoded)?);
                Ok(Some(result))
            })
            .await
    }

    pub async fn list_installations(&self, session: &str) -> AuthResult<Vec<InstallationDetails>> {
        self.authentication()?;
        let _guard = self.0.state.lock().await;
        let at = now(self);
        self.0
            .store
            .with_authentication(at, |state| {
                administrator(state, session, at)?;
                let mut result: Vec<_> = state
                    .installation_requests
                    .values()
                    .map(|request| details(request, state.clients.get(&request.id)))
                    .collect();
                result.extend(
                    state
                        .clients
                        .values()
                        .filter(|c| !state.installation_requests.contains_key(&c.client_id))
                        .map(client_details),
                );
                result.sort_by(|a, b| a.id.cmp(&b.id));
                Ok(result)
            })
            .await
    }

    pub async fn installation(
        &self,
        session: &str,
        installation_id: &str,
    ) -> AuthResult<InstallationDetails> {
        self.authentication()?;
        let _guard = self.0.state.lock().await;
        let at = now(self);
        self.0
            .store
            .with_authentication(at, |state| {
                administrator(state, session, at)?;
                if let Some(request) = state.installation_requests.get(installation_id) {
                    return Ok(details(request, state.clients.get(&request.id)));
                }
                state
                    .clients
                    .get(installation_id)
                    .map(client_details)
                    .ok_or_else(|| AuthError::new(404, "installation_unknown"))
            })
            .await
    }
}
