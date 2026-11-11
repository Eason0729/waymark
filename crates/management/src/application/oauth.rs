//! OAuth consent and approval operations, serialized with accounts and authentication changes.
mod token;

use super::{
    authentication::{digest, timestamp, token},
    new_id,
    sign_in::authenticate_session,
};
use crate::{
    Core,
    authentication::{AuthError, AuthResult, User},
    oauth::*,
    persistence::{self, AuthenticationSnapshot},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const CONSENT_SECONDS: i64 = 600;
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
        let service_address = request.validate()?;
        self.authentication()?;
        let hub = self.0.hub.lock().await;
        let registered = hub.registrations.values().any(|registration| {
            registration.route.paths.iter().any(|path| {
                service_address == format!("https://{}{}", registration.route.hostname, path)
            })
        });
        if !registered {
            return Err(AuthError::new(400, "invalid_target"));
        }
        let at = super::authentication::now(self);
        let binding_token = Zeroizing::new(token());
        let id = new_id();
        self.0
            .store
            .transact_authentication(at, |snapshot| {
                if snapshot.oauth_consents.len() >= self.authentication()?.policy.maximum_records {
                    return Err(AuthError::new(429, "authentication_limit"));
                }
                snapshot.oauth_consents.insert(
                    id.clone(),
                    persistence::OAuthConsent {
                        id: id.clone(),
                        client_id: request.client_id.clone(),
                        client_name: metadata
                            .client_name
                            .clone()
                            .unwrap_or_else(|| request.client_id.clone()),
                        redirect_uri: request.redirect_uri.clone(),
                        service_address,
                        scope: "mcp".into(),
                        code_challenge: request.code_challenge.clone(),
                        token_endpoint_auth_method: metadata.token_endpoint_auth_method.clone(),
                        state: request.state.clone(),
                        user_id: None,
                        binding_hash: digest(&binding_token),
                        created_at: at,
                        expires_at: at + CONSENT_SECONDS,
                        approved: None,
                        approval_id: None,
                        code_id: None,
                        response: None,
                    },
                );
                Ok(())
            })
            .await?;
        Ok(OAuthConsentRequest {
            id,
            binding_token,
            expires_at: timestamp(at + CONSENT_SECONDS),
        })
    }

    pub async fn oauth_consent(
        &self,
        session: &str,
        binding: &str,
        id: &str,
    ) -> AuthResult<OAuthConsentDetails> {
        let (details, _) = self
            .transact_authentication(|snapshot, at| {
                let actor = authenticate_session(snapshot, session, at)?.clone();
                let mut consent = known_consent(snapshot, &actor.user_id, binding, id, at)?;
                consent.user_id = Some(actor.user_id);
                let redirect_url = consent
                    .response
                    .as_ref()
                    .map(|_| self.replay_oauth_decision(snapshot, &consent, at))
                    .transpose()?
                    .map(|decision| decision.redirect_url);
                let details = OAuthConsentDetails {
                    id: consent.id.clone(),
                    client_id: consent.client_id.clone(),
                    client_name: consent.client_name.clone(),
                    service_address: consent.service_address.clone(),
                    redirect_uri: consent.redirect_uri.clone(),
                    scope: consent.scope.clone(),
                    expires_at: timestamp(consent.expires_at),
                    approved: consent.approved,
                    redirect_url,
                };
                snapshot.oauth_consents.insert(consent.id.clone(), consent);
                Ok(details)
            })
            .await?;
        Ok(details)
    }

    pub async fn decide_oauth_consent(
        &self,
        session: &str,
        binding: &str,
        id: &str,
        approve: bool,
    ) -> AuthResult<OAuthDecision> {
        let (decision, _) = self
            .transact_authentication(|snapshot, at| {
                let actor = authenticate_session(snapshot, session, at)?.clone();
                let mut consent = known_consent(snapshot, &actor.user_id, binding, id, at)?;
                if consent.approved.is_some_and(|previous| previous != approve) {
                    return Err(AuthError::new(409, "oauth_consent_decided"));
                }
                if consent.approved.is_some() {
                    return self.replay_oauth_decision(snapshot, &consent, at);
                }
                consent.user_id = Some(actor.user_id.clone());
                let (key, value) = if approve {
                    (
                        "code",
                        self.create_oauth_authorization_code(
                            snapshot,
                            &mut consent,
                            &actor.user_id,
                            at,
                        )?,
                    )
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
                let encoded = Zeroizing::new(
                    serde_json::to_vec(&decision).map_err(|_| AuthError::unavailable())?,
                );
                consent.response = Some(
                    self.authentication()?
                        .key
                        .seal(&format!("oauth-consent:{}", consent.id), &encoded)?,
                );
                consent.approved = Some(approve);
                snapshot.oauth_consents.insert(consent.id.clone(), consent);
                Ok(decision)
            })
            .await?;
        Ok(decision)
    }

    fn create_oauth_authorization_code(
        &self,
        snapshot: &mut AuthenticationSnapshot,
        consent: &mut persistence::OAuthConsent,
        user_id: &str,
        at: i64,
    ) -> AuthResult<Zeroizing<String>> {
        let maximum = self.authentication()?.policy.maximum_records;
        if snapshot.oauth_authorization_codes.len() >= maximum {
            return Err(AuthError::new(429, "authentication_limit"));
        }
        let approval_id = approval(snapshot, consent, user_id, at, maximum)?;
        let code = Zeroizing::new(token());
        let code_id = data_encoding::HEXLOWER.encode(&digest(&code));
        snapshot.oauth_authorization_codes.insert(
            code_id.clone(),
            persistence::OAuthAuthorizationCode {
                id: code_id.clone(),
                approval_id: approval_id.clone(),
                redirect_uri: consent.redirect_uri.clone(),
                code_challenge: consent.code_challenge.clone(),
                token_endpoint_auth_method: consent.token_endpoint_auth_method.clone(),
                expires_at: at + CODE_SECONDS,
                consumed: false,
            },
        );
        consent.code_id = Some(code_id);
        consent.approval_id = Some(approval_id);
        Ok(code)
    }

    fn replay_oauth_decision(
        &self,
        snapshot: &AuthenticationSnapshot,
        consent: &persistence::OAuthConsent,
        at: i64,
    ) -> AuthResult<OAuthDecision> {
        if consent.approved == Some(true) {
            let valid_approval = consent
                .approval_id
                .as_ref()
                .and_then(|id| snapshot.oauth_approvals.get(id))
                .is_some_and(|a| !a.revoked && a.expires_at.is_none_or(|expiry| expiry > at));
            let valid_code = consent
                .code_id
                .as_ref()
                .and_then(|id| snapshot.oauth_authorization_codes.get(id))
                .is_some_and(|code| !code.consumed && code.expires_at > at);
            if !valid_approval || !valid_code {
                return Err(AuthError::new(409, "oauth_consent_unavailable"));
            }
        }
        let sealed = consent
            .response
            .as_deref()
            .ok_or_else(|| AuthError::new(409, "oauth_consent_unavailable"))?;
        let bytes = self
            .authentication()?
            .key
            .unseal(&format!("oauth-consent:{}", consent.id), sealed)?;
        serde_json::from_slice(&bytes).map_err(|_| AuthError::unavailable())
    }

    pub async fn oauth_approvals(&self, session: &str) -> AuthResult<Vec<OAuthApproval>> {
        let (approvals, _) = self
            .transact_authentication(|snapshot, at| {
                let actor = authenticate_session(snapshot, session, at)?;
                snapshot
                    .oauth_approvals
                    .values()
                    .filter(|a| a.user_id == actor.user_id || actor.admin)
                    .map(|a| {
                        let user = User::from(&snapshot.account(&a.user_id)?);
                        Ok(OAuthApproval {
                            id: a.id.clone(),
                            client_id: a.client_id.clone(),
                            client_name: a.client_name.clone(),
                            user,
                            service_address: a.service_address.clone(),
                            scope: a.scope.clone(),
                            created_at: timestamp(a.created_at),
                            expires_at: a.expires_at.map(timestamp),
                            revoked: a.revoked,
                        })
                    })
                    .collect()
            })
            .await?;
        Ok(approvals)
    }

    pub async fn revoke_oauth_approval(&self, session: &str, id: &str) -> AuthResult<()> {
        let (version, mut hub) = self
            .transact_authentication(|snapshot, at| {
                let actor = authenticate_session(snapshot, session, at)?.clone();
                let approval = snapshot
                    .oauth_approvals
                    .get_mut(id)
                    .filter(|a| a.user_id == actor.user_id || actor.admin)
                    .ok_or_else(|| AuthError::new(404, "oauth_approval_unknown"))?;
                if approval.revoked {
                    return Ok(None);
                }
                approval.revoked = true;
                snapshot
                    .oauth_authorization_codes
                    .retain(|_, code| code.approval_id != id);
                snapshot.authentication_version += 1;
                Ok(Some(snapshot.authentication_version as u64))
            })
            .await?;
        if let Some(version) = version {
            hub.publish_authentication_version(version);
        }
        Ok(())
    }
}

fn known_consent(
    snapshot: &AuthenticationSnapshot,
    user_id: &str,
    binding: &str,
    id: &str,
    at: i64,
) -> AuthResult<persistence::OAuthConsent> {
    let consent = snapshot
        .oauth_consents
        .get(id)
        .filter(|c| c.expires_at > at)
        .ok_or_else(|| AuthError::new(404, "oauth_consent_unknown"))?;
    if !bool::from(consent.binding_hash.ct_eq(&digest(binding))) {
        return Err(AuthError::new(404, "oauth_consent_unknown"));
    }
    if consent
        .user_id
        .as_deref()
        .is_some_and(|owner| owner != user_id)
    {
        return Err(AuthError::new(403, "oauth_consent_user_mismatch"));
    }
    Ok(consent.clone())
}

fn approval(
    snapshot: &mut AuthenticationSnapshot,
    consent: &persistence::OAuthConsent,
    user_id: &str,
    at: i64,
    maximum: usize,
) -> AuthResult<String> {
    let existing = snapshot.oauth_approvals.values_mut().find(|a| {
        a.client_id == consent.client_id
            && a.user_id == user_id
            && a.service_address == consent.service_address
            && !a.revoked
    });
    if let Some(existing) = existing {
        if existing.expires_at.is_none_or(|expiry| expiry > at) {
            return Ok(existing.id.clone());
        }
        existing.revoked = true;
    }
    if snapshot.oauth_approvals.len() >= maximum {
        return Err(AuthError::new(429, "authentication_limit"));
    }
    let id = new_id();
    snapshot.oauth_approvals.insert(
        id.clone(),
        persistence::OAuthApproval {
            id: id.clone(),
            client_id: consent.client_id.clone(),
            client_name: consent.client_name.clone(),
            user_id: user_id.into(),
            service_address: consent.service_address.clone(),
            scope: consent.scope.clone(),
            created_at: at,
            expires_at: None,
            revoked: false,
        },
    );
    Ok(id)
}
