//! Installation confirmation and administrator decisions in the account transaction.
use super::super::{
    authentication::{Authentication, digest, now, timestamp, token},
    new_id,
    sign_in::authenticate_dashboard,
};
use crate::{
    Core,
    authentication::{AuthError, AuthResult, InstallationDetails},
    persistence::{Account, AuthenticationSnapshot, InstallationRequest},
};
use serde_json::{Value, json};
use std::collections::HashSet;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn administrator<'a>(
    snapshot: &'a AuthenticationSnapshot,
    dashboard_token: &str,
    at: i64,
) -> AuthResult<&'a Account> {
    let actor = authenticate_dashboard(snapshot, dashboard_token, at)?;
    if !actor.admin {
        return Err(AuthError::new(403, "administrator_required"));
    }
    Ok(actor)
}
/// What the hub and Core's own installation record say about installations.
struct Activity {
    /// Client IDs with an open Interconnect session.
    connected: HashSet<String>,
    /// Core's own client ID.
    core: Option<String>,
}
impl Activity {
    fn connected(&self, id: &str) -> bool {
        self.connected.contains(id)
    }
    fn used_by_core(&self, id: &str) -> bool {
        self.core.as_deref() == Some(id)
    }
}

fn details(
    request: &InstallationRequest,
    client: Option<&crate::persistence::Installation>,
    activity: &Activity,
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
        connected: activity.connected(&request.id),
        used_by_core: activity.used_by_core(&request.id),
    }
}
fn client_details(
    client: &crate::persistence::Installation,
    activity: &Activity,
) -> InstallationDetails {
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
        connected: activity.connected(&client.client_id),
        used_by_core: activity.used_by_core(&client.client_id),
    }
}

fn installation_name(approve: bool, name: Option<&str>) -> AuthResult<Option<String>> {
    let invalid = || AuthError::new(400, "installation_name_invalid");
    match (approve, name.map(str::trim)) {
        (true, Some(name)) => {
            let valid = !name.is_empty()
                && name.chars().count() <= 200
                && !name.chars().any(char::is_control);
            valid.then(|| Some(name.to_owned())).ok_or_else(invalid)
        }
        (false, None) => Ok(None),
        _ => Err(invalid()),
    }
}

fn confirmation_context(installation_id: &str) -> String {
    format!("installation_confirmation:{installation_id}")
}

impl Core {
    async fn installation_activity(&self) -> AuthResult<Activity> {
        let connected = {
            let hub = self.0.hub.lock().await;
            hub.sessions
                .keys()
                .filter(|id| hub.is_connected(id))
                .cloned()
                .collect()
        };
        let core = self.0.store.local_access_token().await?;
        Ok(Activity {
            connected,
            core: core.map(|core| core.client_id),
        })
    }

    /// Start an installation: return its installation token and approval URL.
    pub async fn install(&self) -> AuthResult<Value> {
        let authentication = self.authentication()?;
        let policy = &authentication.policy;
        let _hub = self.0.hub.lock().await;
        self.ensure_running()?;
        let at = now(self);
        let secret = Zeroizing::new(token());
        let request = InstallationRequest {
            id: new_id(),
            name: None,
            token_hash: digest(&secret),
            created_at: at,
            expires_at: at + policy.installation_lifetime.as_secs() as i64,
            approve: None,
            decided_at: None,
            refresh_token_hash: None,
            confirmation: None,
        };
        let result = json!({
            "id": request.id,
            "installation_token": secret.as_str(),
            "url": format!("https://{}/approve?id={}", self.0.config.hostname, request.id),
            "expires_at": timestamp(request.expires_at),
        });
        self.0
            .store
            .transact_authentication(at, |snapshot| {
                if snapshot.installation_requests.len() >= policy.maximum_records {
                    return Err(AuthError::new(429, "installation_limit"));
                }
                snapshot
                    .installation_requests
                    .insert(request.id.clone(), request);
                Ok(result)
            })
            .await
    }

    /// An administrator approves (with a name) or denies an installation. Repeating the same
    /// decision succeeds; a different decision for a decided installation fails.
    pub async fn decide_installation(
        &self,
        dashboard_token: &str,
        installation_id: &str,
        approve: bool,
        name: Option<&str>,
    ) -> AuthResult<()> {
        self.authentication()?;
        let name = installation_name(approve, name)?;
        let (result, _) = self
            .transact_authentication(|snapshot, at| {
                administrator(snapshot, dashboard_token, at)?;
                let request = snapshot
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
                Ok(())
            })
            .await?;
        tracing::info!(installation_id, approve, name, "Installation decided");
        Ok(result)
    }

    /// An installation token recovers the same confirmation only until its advertised deadline.
    pub async fn confirm_installation(
        &self,
        installation_token: &str,
    ) -> AuthResult<Option<Value>> {
        let authentication = self.authentication()?;
        let hash = digest(installation_token);
        let (confirmation, _) = self
            .transact_authentication(|snapshot, _| {
                let request = snapshot
                    .installation_requests
                    .values()
                    .find(|r| bool::from(r.token_hash.ct_eq(&hash)))
                    .ok_or_else(|| AuthError::new(410, "installation_unavailable"))?;
                let client = snapshot.clients.get(&request.id);
                if client.is_some_and(|client| client.revoked) {
                    return Err(AuthError::new(403, "installation_revoked"));
                }
                match request.approve {
                    None => return Ok(None),
                    Some(false) => return Err(AuthError::new(403, "installation_denied")),
                    Some(true) => (),
                }
                if let Some(sealed) = &request.confirmation {
                    let bytes = authentication
                        .key
                        .unseal(&confirmation_context(&request.id), sealed)?;
                    return serde_json::from_slice(&bytes)
                        .map(Some)
                        .map_err(|_| AuthError::unavailable());
                }
                if client.is_some() {
                    return Err(AuthError::unavailable());
                }
                let id = request.id.clone();
                confirm_approved(snapshot, authentication, &id).map(Some)
            })
            .await?;
        if confirmation.is_some() {
            tracing::info!("Installation confirmed");
        }
        Ok(confirmation)
    }

    pub async fn list_installations(
        &self,
        dashboard_token: &str,
    ) -> AuthResult<Vec<InstallationDetails>> {
        self.authentication()?;
        let activity = self.installation_activity().await?;
        let (installations, _) = self
            .transact_authentication(|snapshot, at| {
                administrator(snapshot, dashboard_token, at)?;
                let requests = snapshot
                    .installation_requests
                    .values()
                    .map(|request| details(request, snapshot.clients.get(&request.id), &activity));
                let local_clients = snapshot
                    .clients
                    .values()
                    .filter(|c| !snapshot.installation_requests.contains_key(&c.client_id))
                    .map(|client| client_details(client, &activity));
                let mut installations: Vec<_> = requests.chain(local_clients).collect();
                installations.sort_by(|a, b| a.id.cmp(&b.id));
                Ok(installations)
            })
            .await?;
        Ok(installations)
    }

    pub async fn installation(
        &self,
        dashboard_token: &str,
        installation_id: &str,
    ) -> AuthResult<InstallationDetails> {
        self.authentication()?;
        let activity = self.installation_activity().await?;
        let (installation, _) = self
            .transact_authentication(|snapshot, at| {
                administrator(snapshot, dashboard_token, at)?;
                if let Some(request) = snapshot.installation_requests.get(installation_id) {
                    let client = snapshot.clients.get(&request.id);
                    return Ok(details(request, client, &activity));
                }
                snapshot
                    .clients
                    .get(installation_id)
                    .map(|client| client_details(client, &activity))
                    .ok_or_else(|| AuthError::new(404, "installation_unknown"))
            })
            .await?;
        Ok(installation)
    }
}

/// Issue the approved installation's client ID and first refresh token, sealed for retries.
fn confirm_approved(
    snapshot: &mut AuthenticationSnapshot,
    authentication: &Authentication,
    installation_id: &str,
) -> AuthResult<Value> {
    let refresh = Zeroizing::new(token());
    let result = json!({"client_id": installation_id, "refresh_token": refresh.as_str()});
    let encoded =
        Zeroizing::new(serde_json::to_vec(&result).map_err(|_| AuthError::unavailable())?);
    let sealed = authentication
        .key
        .seal(&confirmation_context(installation_id), &encoded)?;
    let request = snapshot
        .installation_requests
        .get_mut(installation_id)
        .expect("found by token");
    request.refresh_token_hash = Some(digest(&refresh));
    request.confirmation = Some(sealed);
    Ok(result)
}
