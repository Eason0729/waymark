//! Authorization-code exchange and opaque access tokens, committed with approval/account checks.
use super::super::authentication::{digest, now, token};
use crate::{
    Core,
    authentication::{AuthError, AuthResult},
    oauth::{
        ClientAssertion, OAuthClientMetadata, OAuthTokenRequest, OAuthTokenResponse,
        service_address,
    },
    persistence::{self, AuthenticationSnapshot},
};
use subtle::ConstantTimeEq;

impl Core {
    /// The HTTP adapter fetches the client document and its declared public keys. Core verifies
    /// the assertion and all code bindings before committing token issuance.
    pub async fn exchange_oauth_code(
        &self,
        request: &OAuthTokenRequest,
        metadata: &OAuthClientMetadata,
        keys: Option<&serde_json::Value>,
    ) -> AuthResult<OAuthTokenResponse> {
        let policy = &self.authentication()?.policy;
        if request.grant_type != "authorization_code" {
            return Err(AuthError::new(400, "unsupported_grant_type"));
        }
        let resource = service_address(&request.resource)?;
        let assertion = metadata.authenticate(
            request,
            keys,
            &format!("https://{}", self.0.config.hostname),
            now(self),
        )?;
        let ((result, version), mut hub) = self
            .transact_authentication(|snapshot, at| {
                let before = snapshot.authentication_version;
                // OAuth errors still commit replay revocation and assertion consumption.
                let result = redeem(
                    snapshot,
                    request,
                    metadata,
                    assertion.as_ref(),
                    &resource,
                    at,
                    policy,
                );
                let version = (snapshot.authentication_version != before)
                    .then_some(snapshot.authentication_version as u64);
                Ok((result, version))
            })
            .await?;
        if let Some(version) = version {
            hub.publish_authentication_version(version);
        }
        result
    }
}

fn redeem(
    snapshot: &mut AuthenticationSnapshot,
    request: &OAuthTokenRequest,
    metadata: &OAuthClientMetadata,
    assertion: Option<&ClientAssertion>,
    resource: &str,
    at: i64,
    policy: &crate::authentication::AuthenticationPolicy,
) -> AuthResult<OAuthTokenResponse> {
    consume_assertion(snapshot, assertion, policy.maximum_records)?;
    let invalid = || AuthError::new(400, "invalid_grant");
    let code_id = data_encoding::HEXLOWER.encode(&digest(&request.code));
    let code = snapshot
        .oauth_authorization_codes
        .get(&code_id)
        .cloned()
        .ok_or_else(invalid)?;
    let approval = snapshot
        .oauth_approvals
        .get(&code.approval_id)
        .ok_or_else(invalid)?;
    if approval.revoked
        || approval.expires_at.is_some_and(|expiry| expiry <= at)
        || approval.client_id != request.client_id
        || approval.service_address != resource
        || code.redirect_uri != request.redirect_uri
        || code.token_endpoint_auth_method != metadata.token_endpoint_auth_method
        || !snapshot
            .accounts
            .get(&approval.user_id)
            .is_some_and(|account| account.enabled)
        || !valid_pkce(&request.code_verifier, &code.code_challenge)
    {
        return Err(invalid());
    }
    if code.consumed {
        let mut revoked = false;
        for token in snapshot
            .oauth_access_tokens
            .values_mut()
            .filter(|token| token.code_id == code_id && !token.revoked)
        {
            token.revoked = true;
            revoked = true;
        }
        if revoked {
            snapshot.authentication_version += 1;
        }
        return Err(invalid());
    }
    if code.expires_at <= at {
        return Err(invalid());
    }
    if snapshot.oauth_access_tokens.len() >= policy.maximum_records {
        return Err(AuthError::new(429, "temporarily_unavailable"));
    }
    let expires_at = approval
        .expires_at
        .unwrap_or(i64::MAX)
        .min(at + policy.oauth_access_token_lifetime.as_secs() as i64);
    let access_token = token();
    let id = data_encoding::HEXLOWER.encode(&digest(&access_token));
    snapshot.oauth_access_tokens.insert(
        id.clone(),
        persistence::OAuthAccessToken {
            id,
            approval_id: code.approval_id,
            code_id: code_id.clone(),
            created_at: at,
            expires_at,
            revoked: false,
        },
    );
    snapshot
        .oauth_authorization_codes
        .get_mut(&code_id)
        .expect("validated code")
        .consumed = true;
    Ok(OAuthTokenResponse {
        access_token,
        token_type: "Bearer".into(),
        expires_in: (expires_at - at) as u64,
        scope: "mcp".into(),
    })
}
fn valid_pkce(verifier: &str, challenge: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
        && bool::from(
            data_encoding::BASE64URL_NOPAD
                .encode(&digest(verifier))
                .as_bytes()
                .ct_eq(challenge.as_bytes()),
        )
}
fn consume_assertion(
    snapshot: &mut AuthenticationSnapshot,
    assertion: Option<&ClientAssertion>,
    maximum: usize,
) -> AuthResult<()> {
    let Some(assertion) = assertion else {
        return Ok(());
    };
    let id =
        data_encoding::HEXLOWER.encode(&digest(&format!("{}\0{}", assertion.iss, assertion.jti)));
    if snapshot.oauth_client_assertions.contains_key(&id) {
        return Err(AuthError::new(401, "invalid_client"));
    }
    if snapshot.oauth_client_assertions.len() >= maximum {
        return Err(AuthError::new(429, "temporarily_unavailable"));
    }
    snapshot.oauth_client_assertions.insert(
        id.clone(),
        persistence::OAuthClientAssertion {
            id,
            expires_at: assertion.exp,
        },
    );
    Ok(())
}
