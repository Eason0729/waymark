//! Browser sign-in, login challenges and browser sessions.
use super::{
    InterconnectHub,
    authentication::{
        Authentication, account_security, digest, timestamp, token, verify_second_factor,
    },
    new_id,
};
use crate::management::error::{Error, Kind, Result};
use crate::management::{
    Core,
    authentication::*,
    persistence::{Account, BrowserSession, LoginChallengeRecord, Table, Tx},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The enabled account that owns a valid `waymark_dashboard` token. The zone-wide
/// `waymark_session` token reaches every proxy, so it never authenticates the dashboard.
pub(crate) async fn authenticate_dashboard(
    tx: &Tx,
    dashboard_token: &str,
    at: i64,
) -> Result<Account> {
    tx.dashboard_account(&digest(dashboard_token), at)
        .await?
        .ok_or(Error::SessionInvalid)
}

pub(crate) fn require_administrator(account: &Account) -> Result<()> {
    if !account.admin {
        return Err(Error::AdministratorRequired);
    }
    Ok(())
}

async fn issue_browser_session(
    tx: &Tx,
    account: &Account,
    authentication: &Authentication,
    at: i64,
    return_url: &str,
) -> Result<BrowserLogin> {
    if tx
        .full(
            Table::BrowserSessions,
            authentication.policy.maximum_records,
        )
        .await?
    {
        return Err(Error::AuthenticationLimit);
    }
    let secret = Zeroizing::new(token());
    let dashboard_secret = Zeroizing::new(token());
    let session = BrowserSession {
        id: new_id(),
        user_id: account.user_id.clone(),
        token_hash: digest(&secret),
        dashboard_token_hash: digest(&dashboard_secret),
        created_at: at,
        expires_at: at + authentication.policy.session_lifetime.as_secs() as i64,
        revoked: false,
    };
    let info = SessionInfo {
        user: User::from(account),
        session_id: session.id.clone(),
        expires_at: timestamp(session.expires_at),
        redirect_url: return_url.to_owned(),
    };
    tx.insert_browser_session(session).await?;
    Ok(BrowserLogin::Session {
        info,
        session_token: secret,
        dashboard_token: dashboard_secret,
    })
}

async fn issue_login_challenge(
    tx: &Tx,
    account: &Account,
    authentication: &Authentication,
    at: i64,
    return_url: &str,
) -> Result<BrowserLogin> {
    if tx
        .full(
            Table::LoginChallenges,
            authentication.policy.maximum_records,
        )
        .await?
    {
        return Err(Error::AuthenticationLimit);
    }
    let secret = Zeroizing::new(token());
    let challenge = LoginChallengeRecord {
        id: new_id(),
        user_id: account.user_id.clone(),
        binding_hash: digest(&secret),
        credential_generation: account.credential_generation,
        expires_at: at + authentication.policy.challenge_lifetime.as_secs() as i64,
        attempts: 0,
        consumed: false,
        return_url: return_url.to_owned(),
    };
    let mut methods = vec!["totp".to_owned()];
    if tx.recovery_codes_remaining(account).await? > 0 {
        methods.push("recovery_code".to_owned());
    }
    let login = BrowserLogin::Challenge {
        challenge: LoginChallenge {
            challenge_id: challenge.id.clone(),
            expires_at: timestamp(challenge.expires_at),
            methods,
        },
        challenge_token: secret,
    };
    tx.insert_login_challenge(challenge).await?;
    Ok(login)
}

impl Core {
    pub async fn sign_in(
        &self,
        name: &str,
        password: &str,
        previous_challenge: Option<&str>,
    ) -> Result<BrowserLogin> {
        self.sign_in_with_return_url(name, password, previous_challenge, None)
            .await
    }

    /// Verify the password, then issue a browser session, or a login challenge when MFA is on.
    pub async fn sign_in_with_return_url(
        &self,
        name: &str,
        password: &str,
        previous_challenge: Option<&str>,
        return_url: Option<&str>,
    ) -> Result<BrowserLogin> {
        let authentication = self.authentication()?;
        if name.len() > 200 || password.len() > 4096 {
            return Err(Error::AuthenticationFailed);
        }
        let verified = self.verify_sign_in_password(name, password).await?;
        let return_url = self.parse_login_return_url(return_url)?;
        let write = self.write().await?;
        let (tx, at) = (&write.tx, write.at);
        // The password was verified outside the transaction; it must still be current.
        let account = tx
            .account(&verified.user_id)
            .await?
            .filter(|account| {
                account.enabled
                    && account.password_hash == verified.password_hash
                    && account.credential_generation == verified.credential_generation
            })
            .ok_or(Error::AuthenticationFailed)?;
        if let Some(previous) = previous_challenge {
            tx.consume_login_challenges(&digest(previous)).await?;
        }
        let login = if account.totp_secret.is_none() {
            self.check_login_destination(&write.hub, &return_url)?;
            issue_browser_session(tx, &account, authentication, at, return_url.as_str()).await?
        } else {
            issue_login_challenge(tx, &account, authentication, at, return_url.as_str()).await?
        };
        write.commit().await?;
        Ok(login)
    }

    /// Unknown names verify against a dummy hash so they take as long as wrong passwords.
    async fn verify_sign_in_password(&self, name: &str, password: &str) -> Result<Account> {
        let authentication = self.authentication()?;
        let account = {
            let (tx, _) = self.read().await?;
            tx.account_by_name(name).await?
        };
        let hash = account.as_ref().map_or_else(
            || authentication.passwords.dummy_hash().to_owned(),
            |account| account.password_hash.clone(),
        );
        let valid = authentication
            .passwords
            .verify(Zeroizing::new(password.to_owned()), hash)
            .await?;
        account
            .filter(|account| valid && account.enabled)
            .ok_or(Error::AuthenticationFailed)
    }

    /// Verify the second factor and issue the browser session. A wrong factor commits only the
    /// challenge's attempt counter.
    pub async fn complete_login_challenge(
        &self,
        id: &str,
        binding: &str,
        totp: Option<&str>,
        recovery_code: Option<&str>,
    ) -> Result<BrowserLogin> {
        let authentication = self.authentication()?;
        let write = self.write().await?;
        let (tx, at) = (&write.tx, write.at);
        let (mut challenge, account) =
            open_login_challenge(tx, authentication, id, binding, at).await?;
        let verified =
            verify_second_factor(tx, &account, authentication, totp, recovery_code, at).await;
        if let Err(error) = verified {
            if error.kind() == Kind::Unauthenticated {
                challenge.attempts += 1;
                tx.save_login_challenge(challenge).await?;
                write.commit().await?;
            }
            return Err(error);
        }
        let url = self.parse_login_return_url(Some(&challenge.return_url))?;
        self.check_login_destination(&write.hub, &url)?;
        let login =
            issue_browser_session(tx, &account, authentication, at, &challenge.return_url).await?;
        challenge.consumed = true;
        tx.save_login_challenge(challenge).await?;
        write.commit().await?;
        Ok(login)
    }

    pub async fn current_user(&self, dashboard_token: &str) -> Result<User> {
        self.authentication()?;
        let (tx, at) = self.read().await?;
        Ok(User::from(
            &authenticate_dashboard(&tx, dashboard_token, at).await?,
        ))
    }

    pub async fn account_security(&self, dashboard_token: &str) -> Result<AccountSecurity> {
        self.authentication()?;
        let (tx, at) = self.read().await?;
        let account = authenticate_dashboard(&tx, dashboard_token, at).await?;
        account_security(&tx, &account).await
    }

    pub async fn list_users(&self, dashboard_token: &str) -> Result<Vec<User>> {
        self.authentication()?;
        let (tx, at) = self.read().await?;
        require_administrator(&authenticate_dashboard(&tx, dashboard_token, at).await?)?;
        Ok(tx.accounts().await?.iter().map(User::from).collect())
    }

    pub async fn user(&self, dashboard_token: &str, user_id: &str) -> Result<User> {
        self.authentication()?;
        let (tx, at) = self.read().await?;
        require_administrator(&authenticate_dashboard(&tx, dashboard_token, at).await?)?;
        Ok(User::from(&tx.existing_account(user_id).await?))
    }

    /// Users list their own sessions; administrators may list any user's sessions.
    pub async fn list_browser_sessions(
        &self,
        dashboard_token: &str,
        user_id: Option<&str>,
    ) -> Result<Vec<Session>> {
        self.authentication()?;
        let (tx, at) = self.read().await?;
        let account = authenticate_dashboard(&tx, dashboard_token, at).await?;
        let target = user_id.unwrap_or(&account.user_id);
        if target != account.user_id {
            require_administrator(&account)?;
        }
        Ok(tx
            .browser_sessions(target)
            .await?
            .into_iter()
            .map(|session| Session {
                id: session.id,
                user_id: session.user_id,
                created_at: timestamp(session.created_at),
                expires_at: timestamp(session.expires_at),
                revoked: session.revoked,
            })
            .collect())
    }

    /// Users revoke their own sessions; administrators may revoke any session.
    pub async fn revoke_browser_session(
        &self,
        dashboard_token: &str,
        session_id: &str,
    ) -> Result<()> {
        self.authentication()?;
        let write = self.write().await?;
        let actor = authenticate_dashboard(&write.tx, dashboard_token, write.at).await?;
        write
            .tx
            .browser_session(session_id)
            .await?
            .filter(|session| session.user_id == actor.user_id || actor.admin)
            .ok_or(Error::SessionUnknown)?;
        write.tx.revoke_browser_session(session_id).await?;
        write.commit().await
    }

    /// Revoke a browser session or OAuth access token.
    pub async fn logout(&self, token: &str) -> Result<()> {
        self.authentication()?;
        let hash = digest(token);
        let write = self.write().await?;
        write.tx.revoke_browser_session_by_token(&hash).await?;
        write
            .tx
            .revoke_oauth_access_token(&data_encoding::HEXLOWER.encode(&hash))
            .await?;
        write.commit().await
    }

    fn parse_login_return_url(&self, return_url: Option<&str>) -> Result<reqwest::Url> {
        let default = format!("https://{}/", self.0.config.hostname);
        let url = reqwest::Url::parse(return_url.unwrap_or(&default))
            .map_err(|_| Error::ReturnUrlInvalid)?;
        let is_login = url.host_str() == Some(self.0.config.hostname.as_str())
            && crate::protocol::validation::canonical_path(url.path().trim_end_matches('/'))
                .is_ok_and(|path| path == "/login");
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port_or_known_default() != Some(443)
            || is_login
        {
            return Err(Error::ReturnUrlInvalid);
        }
        Ok(url)
    }

    /// Check route membership only after the account proves all required credentials.
    fn check_login_destination(&self, hub: &InterconnectHub, url: &reqwest::Url) -> Result<()> {
        if url.host_str().is_some_and(|host| {
            host == self.0.config.hostname || hub.route_by_hostname(host).is_some()
        }) {
            Ok(())
        } else {
            Err(Error::ReturnUrlInvalid)
        }
    }
}

/// A login challenge that is bound to `binding`, unexpired, unconsumed, and still has attempts,
/// with its enabled account.
async fn open_login_challenge(
    tx: &Tx,
    authentication: &Authentication,
    id: &str,
    binding: &str,
    at: i64,
) -> Result<(LoginChallengeRecord, Account)> {
    let challenge = tx
        .login_challenge(id)
        .await?
        .filter(|challenge| bool::from(challenge.binding_hash.ct_eq(&digest(binding))))
        .ok_or(Error::ChallengeUnavailable)?;
    let account = tx
        .account(&challenge.user_id)
        .await?
        .filter(|account| {
            account.enabled && account.credential_generation == challenge.credential_generation
        })
        .ok_or(Error::ChallengeUnavailable)?;
    if challenge.consumed || challenge.expires_at <= at {
        return Err(Error::ChallengeUnavailable);
    }
    if challenge.attempts >= i64::from(authentication.policy.challenge_attempts) {
        return Err(Error::AuthenticationLimit);
    }
    Ok((challenge, account))
}
