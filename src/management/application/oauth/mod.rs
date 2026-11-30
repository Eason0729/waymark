//! OAuth consent and approval operations, serialized with accounts and authentication changes.
mod token;

use super::{
    authentication::{digest, timestamp, token},
    new_id,
    sign_in::authenticate_dashboard,
};
use crate::management::persistence::storage_error;
use crate::management::{
    Core,
    authentication::{AuthError, AuthResult, ErrorKind, User},
    oauth::*,
    persistence::{self, AuthTx, Table},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(in crate::management) const CONSENT_SECONDS: i64 = 600;
const CODE_SECONDS: i64 = 300;

impl Core {
    /// The HTTP adapter fetches metadata; Core validates its identity, callback and request
    /// before storing consent. This operation makes no service authorization decision.
    pub async fn request_oauth_consent(
        &self,
        request: OAuthAuthorizationRequest,
        metadata: OAuthClientMetadata,
    ) -> AuthResult<OAuthConsentRequest> {
        metadata.validate(&request)?;
        let label = request.validate(&self.0.config.zone)?;
        let write = self.write_authentication().await?;
        let hostname = format!("{label}.{}", self.0.config.zone);
        if write.hub.route_by_hostname(&hostname).is_none() {
            return Err(AuthError::new(ErrorKind::InvalidRequest, "invalid_target"));
        }
        let (tx, at) = (&write.tx, write.at);
        let binding_token = Zeroizing::new(token());
        let id = new_id();
        if tx
            .full(
                Table::OAuthConsents,
                self.authentication()?.policy.maximum_records,
            )
            .await?
        {
            return Err(AuthError::new(
                ErrorKind::RateLimited,
                "authentication_limit",
            ));
        }
        tx.insert_oauth_consent(persistence::OAuthConsent {
            id: id.clone(),
            client_id: request.client_id.clone(),
            client_name: metadata
                .client_name
                .clone()
                .unwrap_or_else(|| request.client_id.clone()),
            redirect_uri: request.redirect_uri.clone(),
            label,
            scope: "mcp".into(),
            code_challenge: request.code_challenge.clone(),
            state: request.state.clone(),
            user_id: None,
            binding_hash: digest(&binding_token),
            created_at: at,
            expires_at: at + CONSENT_SECONDS,
            approved: None,
            approval_id: None,
            code_id: None,
            response: None,
        })
        .await?;
        write.commit().await?;
        Ok(OAuthConsentRequest {
            id,
            binding_token,
            expires_at: timestamp(at + CONSENT_SECONDS),
        })
    }

    pub async fn oauth_consent(
        &self,
        dashboard_token: &str,
        binding: &str,
        id: &str,
    ) -> AuthResult<OAuthConsentDetails> {
        let (tx, at) = self.read_authentication().await?;
        let actor = authenticate_dashboard(&tx, dashboard_token, at).await?;
        let consent = known_consent(&tx, &actor.user_id, binding, id, at).await?;
        let redirect_url = if consent.response.is_some() {
            match self.replay_oauth_decision(&tx, &consent, at).await {
                Ok(decision) => Some(decision.redirect_url),
                Err(error) if error.code == "oauth_consent_unavailable" => None,
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        Ok(OAuthConsentDetails {
            id: consent.id,
            client_id: consent.client_id,
            client_name: consent.client_name,
            label: consent.label,
            redirect_uri: consent.redirect_uri,
            scope: consent.scope,
            expires_at: timestamp(consent.expires_at),
            approved: consent.approved,
            redirect_url,
        })
    }

    pub async fn decide_oauth_consent(
        &self,
        dashboard_token: &str,
        binding: &str,
        id: &str,
        approve: bool,
    ) -> AuthResult<OAuthDecision> {
        let write = self.write_authentication().await?;
        let (tx, at) = (&write.tx, write.at);
        let actor = authenticate_dashboard(tx, dashboard_token, at).await?;
        let mut consent = known_consent(tx, &actor.user_id, binding, id, at).await?;
        if consent.approved.is_some_and(|previous| previous != approve) {
            return Err(AuthError::new(ErrorKind::Conflict, "oauth_consent_decided"));
        }
        if consent.approved.is_some() {
            return self.replay_oauth_decision(tx, &consent, at).await;
        }
        consent.user_id = Some(actor.user_id.clone());
        let (key, value) = if approve {
            let code = self
                .create_oauth_authorization_code(tx, &mut consent, &actor.user_id, at)
                .await?;
            ("code", code)
        } else {
            ("error", Zeroizing::new("access_denied".into()))
        };
        let mut redirect = reqwest::Url::parse(&callback(
            &consent.redirect_uri,
            consent.state.as_deref(),
            key,
            &value,
        ))
        .expect("validated callback");
        redirect
            .query_pairs_mut()
            .append_pair("iss", &format!("https://{}", self.0.config.hostname));
        let decision = OAuthDecision {
            redirect_url: redirect.into(),
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&decision).map_err(storage_error)?);
        consent.response = Some(
            self.authentication()?
                .key
                .seal(&format!("oauth-consent:{}", consent.id), &encoded)?,
        );
        consent.approved = Some(approve);
        tx.save_oauth_consent(consent).await?;
        write.commit().await?;
        Ok(decision)
    }

    async fn create_oauth_authorization_code(
        &self,
        tx: &AuthTx,
        consent: &mut persistence::OAuthConsent,
        user_id: &str,
        at: i64,
    ) -> AuthResult<Zeroizing<String>> {
        let maximum = self.authentication()?.policy.maximum_records;
        if tx.full(Table::OAuthAuthorizationCodes, maximum).await? {
            return Err(AuthError::new(
                ErrorKind::RateLimited,
                "authentication_limit",
            ));
        }
        let approval_id = approval(tx, consent, user_id, at, maximum).await?;
        let code = Zeroizing::new(token());
        let code_id = data_encoding::HEXLOWER.encode(&digest(&code));
        tx.insert_oauth_authorization_code(persistence::OAuthAuthorizationCode {
            id: code_id.clone(),
            approval_id: approval_id.clone(),
            redirect_uri: consent.redirect_uri.clone(),
            code_challenge: consent.code_challenge.clone(),
            expires_at: at + CODE_SECONDS,
            consumed: false,
        })
        .await?;
        consent.code_id = Some(code_id);
        consent.approval_id = Some(approval_id);
        Ok(code)
    }

    async fn replay_oauth_decision(
        &self,
        tx: &AuthTx,
        consent: &persistence::OAuthConsent,
        at: i64,
    ) -> AuthResult<OAuthDecision> {
        if consent.approved == Some(true) {
            let approval = match &consent.approval_id {
                Some(id) => tx.oauth_approval(id).await?,
                None => None,
            };
            let valid_approval = approval
                .is_some_and(|a| !a.revoked && a.expires_at.is_none_or(|expiry| expiry > at));
            let code = match &consent.code_id {
                Some(id) => tx.oauth_authorization_code(id).await?,
                None => None,
            };
            let valid_code = code.is_some_and(|code| !code.consumed && code.expires_at > at);
            if !valid_approval || !valid_code {
                return Err(AuthError::new(
                    ErrorKind::Conflict,
                    "oauth_consent_unavailable",
                ));
            }
        }
        let sealed = consent
            .response
            .as_deref()
            .ok_or_else(|| AuthError::new(ErrorKind::Conflict, "oauth_consent_unavailable"))?;
        let bytes = self
            .authentication()?
            .key
            .unseal(&format!("oauth-consent:{}", consent.id), sealed)?;
        serde_json::from_slice(&bytes).map_err(|cause| storage_error(cause).into())
    }

    pub async fn oauth_approvals(&self, dashboard_token: &str) -> AuthResult<Vec<OAuthApproval>> {
        let (tx, at) = self.read_authentication().await?;
        let actor = authenticate_dashboard(&tx, dashboard_token, at).await?;
        let mut approvals = Vec::new();
        for a in tx.oauth_approvals().await? {
            if a.user_id != actor.user_id && !actor.admin {
                continue;
            }
            let user = User::from(&tx.existing_account(&a.user_id).await?);
            approvals.push(OAuthApproval {
                id: a.id,
                client_id: a.client_id,
                client_name: a.client_name,
                user,
                label: a.label,
                scope: a.scope,
                created_at: timestamp(a.created_at),
                expires_at: a.expires_at.map(timestamp),
                revoked: a.revoked,
            });
        }
        Ok(approvals)
    }

    pub async fn revoke_oauth_approval(&self, dashboard_token: &str, id: &str) -> AuthResult<()> {
        let write = self.write_authentication().await?;
        let actor = authenticate_dashboard(&write.tx, dashboard_token, write.at).await?;
        write
            .tx
            .oauth_approval(id)
            .await?
            .filter(|a| a.user_id == actor.user_id || actor.admin)
            .ok_or_else(|| AuthError::new(ErrorKind::NotFound, "oauth_approval_unknown"))?;
        write.tx.revoke_oauth_approval(id).await?;
        Ok(write.commit().await?)
    }
}

async fn known_consent(
    tx: &AuthTx,
    user_id: &str,
    binding: &str,
    id: &str,
    at: i64,
) -> AuthResult<persistence::OAuthConsent> {
    let consent = tx
        .oauth_consent(id)
        .await?
        .filter(|c| c.expires_at > at)
        .ok_or_else(|| AuthError::new(ErrorKind::NotFound, "oauth_consent_unknown"))?;
    if !bool::from(consent.binding_hash.ct_eq(&digest(binding))) {
        return Err(AuthError::new(ErrorKind::NotFound, "oauth_consent_unknown"));
    }
    if consent
        .user_id
        .as_deref()
        .is_some_and(|owner| owner != user_id)
    {
        return Err(AuthError::new(
            ErrorKind::Forbidden,
            "oauth_consent_user_mismatch",
        ));
    }
    Ok(consent)
}

/// The user's active approval of this client and service, created if needed. An expired one
/// is revoked and replaced.
async fn approval(
    tx: &AuthTx,
    consent: &persistence::OAuthConsent,
    user_id: &str,
    at: i64,
    maximum: usize,
) -> AuthResult<String> {
    let existing = tx
        .active_oauth_approval(&consent.client_id, user_id, &consent.label)
        .await?;
    if let Some(existing) = existing {
        if existing.expires_at.is_none_or(|expiry| expiry > at) {
            return Ok(existing.id);
        }
        tx.revoke_oauth_approval(&existing.id).await?;
    }
    if tx.full(Table::OAuthApprovals, maximum).await? {
        return Err(AuthError::new(
            ErrorKind::RateLimited,
            "authentication_limit",
        ));
    }
    let id = new_id();
    tx.insert_oauth_approval(persistence::OAuthApproval {
        id: id.clone(),
        client_id: consent.client_id.clone(),
        client_name: consent.client_name.clone(),
        user_id: user_id.into(),
        label: consent.label.clone(),
        scope: consent.scope.clone(),
        created_at: at,
        expires_at: None,
        revoked: false,
    })
    .await?;
    Ok(id)
}
