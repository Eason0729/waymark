//! Installation confirmation and administrator decisions in the account transaction.
use super::super::{
    authentication::{digest, timestamp, token},
    new_id,
    sign_in::{authenticate_dashboard, require_administrator},
};
use crate::management::persistence::storage_error;
use crate::management::{
    Core,
    authentication::{
        AuthError, AuthResult, ConfirmResponse, ErrorKind, InstallResponse, InstallationDetails,
    },
    persistence::{Account, AuthTx, InstallationRequest, Table},
};
use std::collections::{HashMap, HashSet};
use zeroize::Zeroizing;

async fn administrator(tx: &AuthTx, dashboard_token: &str, at: i64) -> AuthResult<Account> {
    let actor = authenticate_dashboard(tx, dashboard_token, at).await?;
    require_administrator(&actor)?;
    Ok(actor)
}
/// What the hub and Core's own installation record say about installations.
struct Activity {
    /// Installation IDs with an open Interconnect session.
    connected: HashSet<String>,
    /// Core's own installation ID.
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
    installation: Option<&crate::management::persistence::Installation>,
    activity: &Activity,
) -> InstallationDetails {
    InstallationDetails {
        id: request.id.clone(),
        name: request.name.clone(),
        created_at: Some(timestamp(request.created_at)),
        expires_at: Some(timestamp(request.expires_at)),
        approved: request.approved,
        client_id: request.confirmation.as_ref().map(|_| request.id.clone()),
        approved_at: request
            .decided_at
            .filter(|_| request.approved == Some(true))
            .map(timestamp),
        revoked: installation.map(|installation| installation.revoked),
        connected: activity.connected(&request.id),
        used_by_core: activity.used_by_core(&request.id),
    }
}
fn installation_details(
    installation: &crate::management::persistence::Installation,
    activity: &Activity,
) -> InstallationDetails {
    InstallationDetails {
        id: installation.id.clone(),
        name: Some(installation.display_name.clone()),
        client_id: Some(installation.id.clone()),
        approved: Some(true),
        approved_at: installation
            .approved_at
            .map(|at| timestamp(prost_types::Timestamp::from(at).seconds)),
        revoked: Some(installation.revoked),
        created_at: None,
        expires_at: None,
        connected: activity.connected(&installation.id),
        used_by_core: activity.used_by_core(&installation.id),
    }
}

fn installation_name(approve: bool, name: Option<&str>) -> AuthResult<Option<String>> {
    let invalid = || AuthError::new(ErrorKind::InvalidRequest, "installation_name_invalid");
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
                .chain(hub.connections.keys())
                .filter(|id| hub.is_connected(id))
                .cloned()
                .collect()
        };
        let core = self.0.store.local_access_token().await?;
        Ok(Activity {
            connected,
            core: core.map(|core| core.installation_id),
        })
    }

    /// Start an installation: return its installation token and approval URL.
    pub async fn install(&self) -> AuthResult<InstallResponse> {
        let policy = &self.authentication()?.policy;
        let write = self.write_authentication().await?;
        let at = write.at;
        if write
            .tx
            .full(Table::InstallationRequests, policy.maximum_records)
            .await?
        {
            return Err(AuthError::new(ErrorKind::RateLimited, "installation_limit"));
        }
        let secret = Zeroizing::new(token());
        let request = InstallationRequest {
            id: new_id(),
            name: None,
            token_hash: digest(&secret),
            created_at: at,
            expires_at: at + policy.installation_lifetime.as_secs() as i64,
            approved: None,
            decided_at: None,
            refresh_token_hash: None,
            confirmation: None,
        };
        let result = InstallResponse {
            id: request.id.clone(),
            installation_token: secret.to_string(),
            url: format!(
                "https://{}/approve?id={}",
                self.0.config.hostname, request.id
            ),
            expires_at: timestamp(request.expires_at),
        };
        write.tx.insert_installation_request(request).await?;
        write.commit().await?;
        Ok(result)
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
        let write = self.write_authentication().await?;
        administrator(&write.tx, dashboard_token, write.at).await?;
        let mut request = write
            .tx
            .installation_request(installation_id)
            .await?
            .ok_or_else(|| AuthError::new(ErrorKind::NotFound, "installation_unknown"))?;
        if request
            .approved
            .is_some_and(|previous| previous != approve || request.name != name)
        {
            return Err(AuthError::new(ErrorKind::Conflict, "installation_decided"));
        }
        if request.approved.is_none() {
            request.approved = Some(approve);
            request.name = name.clone();
            request.decided_at = Some(write.at);
            write.tx.save_installation_request(request).await?;
        }
        write.commit().await?;
        tracing::info!(installation_id, approve, name, "Installation decided");
        Ok(())
    }

    /// An installation token recovers the same confirmation only until its advertised deadline.
    pub async fn confirm_installation(
        &self,
        installation_token: &str,
    ) -> AuthResult<Option<ConfirmResponse>> {
        let authentication = self.authentication()?;
        let write = self.write_authentication().await?;
        let tx = &write.tx;
        let request = tx
            .installation_request_by_token(&digest(installation_token))
            .await?
            .ok_or_else(|| AuthError::new(ErrorKind::Gone, "installation_unavailable"))?;
        let installation = tx.installation(&request.id).await?;
        if installation
            .as_ref()
            .is_some_and(|installation| installation.revoked)
        {
            return Err(AuthError::new(ErrorKind::Forbidden, "installation_revoked"));
        }
        match request.approved {
            None => return Ok(None),
            Some(false) => return Err(AuthError::new(ErrorKind::Forbidden, "installation_denied")),
            Some(true) => (),
        }
        if let Some(sealed) = &request.confirmation {
            let bytes = authentication
                .key
                .unseal(&confirmation_context(&request.id), sealed)?;
            return serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|cause| storage_error(cause).into());
        }
        if installation.is_some() {
            return Err(storage_error("installation exists without its confirmation").into());
        }
        // Issue the installation ID and first refresh token, sealed for retries.
        let refresh = Zeroizing::new(token());
        let result = ConfirmResponse {
            client_id: request.id.clone(),
            refresh_token: refresh.to_string(),
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&result).map_err(storage_error)?);
        let sealed = authentication
            .key
            .seal(&confirmation_context(&request.id), &encoded)?;
        tx.confirm_installation_request(request, digest(&refresh), sealed)
            .await?;
        write.commit().await?;
        tracing::info!("Installation confirmed");
        Ok(Some(result))
    }

    pub async fn list_installations(
        &self,
        dashboard_token: &str,
    ) -> AuthResult<Vec<InstallationDetails>> {
        let (requests, installations) = {
            let (tx, at) = self.read_authentication().await?;
            administrator(&tx, dashboard_token, at).await?;
            (tx.installation_requests().await?, tx.installations().await?)
        };
        let activity = self.installation_activity().await?;
        let installations: HashMap<_, _> = installations
            .into_iter()
            .map(|installation| (installation.id.clone(), installation))
            .collect();
        let request_ids: HashSet<_> = requests.iter().map(|r| r.id.clone()).collect();
        let from_requests = requests
            .iter()
            .map(|request| details(request, installations.get(&request.id), &activity));
        let local_installations = installations
            .values()
            .filter(|i| !request_ids.contains(&i.id))
            .map(|installation| installation_details(installation, &activity));
        let mut results: Vec<_> = from_requests.chain(local_installations).collect();
        results.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(results)
    }

    pub async fn installation(
        &self,
        dashboard_token: &str,
        installation_id: &str,
    ) -> AuthResult<InstallationDetails> {
        let (request, installation) = {
            let (tx, at) = self.read_authentication().await?;
            administrator(&tx, dashboard_token, at).await?;
            (
                tx.installation_request(installation_id).await?,
                tx.installation(installation_id).await?,
            )
        };
        let activity = self.installation_activity().await?;
        match (request, installation) {
            (Some(request), installation) => {
                Ok(details(&request, installation.as_ref(), &activity))
            }
            (None, Some(installation)) => Ok(installation_details(&installation, &activity)),
            (None, None) => Err(AuthError::new(ErrorKind::NotFound, "installation_unknown")),
        }
    }
}
