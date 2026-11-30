//! Authorization-code exchange and opaque access tokens, committed with approval/account checks.
use super::super::authentication::{digest, token};
use crate::management::error::{Error, Result};
use crate::management::{
    Core, Kind,
    oauth::{OAuthTokenRequest, OAuthTokenResponse, label},
    persistence::{self, AuthTx, Table},
};
use subtle::ConstantTimeEq;

impl Core {
    /// Fetches no client document: the authorization request validated it, and the code binds
    /// that client, redirect URI and PKCE challenge. Core verifies every binding before
    /// committing token issuance.
    pub async fn exchange_oauth_code(
        &self,
        request: &OAuthTokenRequest,
    ) -> Result<OAuthTokenResponse> {
        let policy = &self.authentication()?.policy;
        if request.grant_type != "authorization_code" {
            return Err(Error::UnsupportedGrantType);
        }
        let write = self.write_authentication().await?;
        let result = redeem(&write.tx, request, &self.0.config.zone, write.at, policy).await;
        // OAuth errors still commit replay revocation; an unavailable store commits nothing.
        if result
            .as_ref()
            .is_err_and(|error| matches!(error.kind(), Kind::Unavailable | Kind::Internal))
        {
            return result;
        }
        write.commit().await?;
        result
    }
}

async fn redeem(
    tx: &AuthTx,
    request: &OAuthTokenRequest,
    zone: &str,
    at: i64,
    policy: &crate::management::authentication::AuthenticationPolicy,
) -> Result<OAuthTokenResponse> {
    let code_id = data_encoding::HEXLOWER.encode(&digest(&request.code));
    let code = tx
        .oauth_authorization_code(&code_id)
        .await?
        .ok_or(Error::InvalidGrant)?;
    if code.consumed {
        tx.revoke_oauth_access_tokens_of_code(&code_id).await?;
        return Err(Error::InvalidGrant);
    }
    let resource = label(&request.resource, zone)?;
    let approval = tx
        .oauth_approval(&code.approval_id)
        .await?
        .ok_or(Error::InvalidGrant)?;
    if approval.client_id != request.client_id
        || approval.label != resource
        || code.redirect_uri != request.redirect_uri
    {
        return Err(Error::InvalidGrant);
    }
    if request.code_verifier.is_empty() {
        return Err(Error::InvalidRequest);
    }
    let enabled = tx
        .account(&approval.user_id)
        .await?
        .is_some_and(|account| account.enabled);
    if code.expires_at <= at
        || approval.revoked
        || approval.expires_at.is_some_and(|expiry| expiry <= at)
        || !enabled
        || !valid_pkce(&request.code_verifier, &code.code_challenge)
    {
        return Err(Error::InvalidGrant);
    }
    if tx
        .full(Table::OAuthAccessTokens, policy.maximum_records)
        .await?
    {
        return Err(Error::TemporarilyUnavailable);
    }
    let expires_at = approval
        .expires_at
        .unwrap_or(i64::MAX)
        .min(at + policy.oauth_access_token_lifetime.as_secs() as i64);
    let access_token = token();
    let id = data_encoding::HEXLOWER.encode(&digest(&access_token));
    tx.insert_oauth_access_token(persistence::OAuthAccessToken {
        id,
        approval_id: code.approval_id,
        code_id: code_id.clone(),
        created_at: at,
        expires_at,
        revoked: false,
    })
    .await?;
    tx.consume_oauth_authorization_code(&code_id).await?;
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
