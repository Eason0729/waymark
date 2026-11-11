//! Browser sign-in, login challenges and browser sessions, all in authentication transactions.
use super::{
    authentication::{
        Authentication, account_security, digest, timestamp, token, verify_second_factor,
    },
    new_id,
};
use crate::{
    Core,
    authentication::*,
    persistence::{Account, AuthenticationSnapshot, BrowserSession, LoginChallengeRecord},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The enabled account that owns a valid `waymark_dashboard` token. The zone-wide
/// `waymark_session` token reaches every proxy, so it never authenticates the dashboard.
pub(crate) fn authenticate_dashboard<'a>(
    snapshot: &'a AuthenticationSnapshot,
    dashboard_token: &str,
    at: i64,
) -> AuthResult<&'a Account> {
    let hash = digest(dashboard_token);
    let session = snapshot
        .browser_sessions
        .values()
        .find(|session| {
            session.is_valid(at) && bool::from(session.dashboard_token_hash.ct_eq(&hash))
        })
        .ok_or_else(|| AuthError::new(401, "session_invalid"))?;
    snapshot
        .accounts
        .get(&session.user_id)
        .filter(|account| account.enabled)
        .ok_or_else(|| AuthError::new(401, "session_invalid"))
}

fn require_administrator(account: &Account) -> AuthResult<()> {
    if !account.admin {
        return Err(AuthError::new(403, "administrator_required"));
    }
    Ok(())
}

fn issue_browser_session(
    snapshot: &mut AuthenticationSnapshot,
    account: &Account,
    authentication: &Authentication,
    at: i64,
    return_url: &str,
) -> AuthResult<BrowserLogin> {
    if snapshot.browser_sessions.len() >= authentication.policy.maximum_records {
        return Err(AuthError::new(429, "authentication_limit"));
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
    let body = serde_json::to_value(SessionInfo {
        user: User::from(account),
        session_id: session.id.clone(),
        expires_at: timestamp(session.expires_at),
        redirect_url: return_url.to_owned(),
    })
    .map_err(|_| AuthError::unavailable())?;
    snapshot
        .browser_sessions
        .insert(session.id.clone(), session);
    Ok(BrowserLogin {
        body,
        session_token: Some(secret),
        dashboard_token: Some(dashboard_secret),
        challenge_token: None,
    })
}

fn issue_login_challenge(
    snapshot: &mut AuthenticationSnapshot,
    account: &Account,
    authentication: &Authentication,
    at: i64,
    return_url: &str,
) -> AuthResult<BrowserLogin> {
    if snapshot.login_challenges.len() >= authentication.policy.maximum_records {
        return Err(AuthError::new(429, "authentication_limit"));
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
    if account_security(snapshot, account).recovery_codes_remaining > 0 {
        methods.push("recovery_code".to_owned());
    }
    let body = serde_json::to_value(LoginChallenge {
        challenge_id: challenge.id.clone(),
        expires_at: timestamp(challenge.expires_at),
        methods,
    })
    .map_err(|_| AuthError::unavailable())?;
    snapshot
        .login_challenges
        .insert(challenge.id.clone(), challenge);
    Ok(BrowserLogin {
        body,
        session_token: None,
        dashboard_token: None,
        challenge_token: Some(secret),
    })
}

impl Core {
    pub async fn sign_in(
        &self,
        name: &str,
        password: &str,
        previous_challenge: Option<&str>,
    ) -> AuthResult<BrowserLogin> {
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
    ) -> AuthResult<BrowserLogin> {
        let return_url = self.login_return_url(return_url).await?;
        let authentication = self.authentication()?;
        if name.len() > 200 || password.len() > 4096 {
            return Err(AuthError::new(401, "authentication_failed"));
        }
        let verified = self.verify_sign_in_password(name, password).await?;
        let (login, _) = self
            .transact_authentication(|snapshot, at| {
                // The password was verified outside the transaction; it must still be current.
                let account = snapshot
                    .accounts
                    .get(&verified.user_id)
                    .filter(|account| {
                        account.enabled
                            && account.password_hash == verified.password_hash
                            && account.credential_generation == verified.credential_generation
                    })
                    .cloned()
                    .ok_or_else(|| AuthError::new(401, "authentication_failed"))?;
                if let Some(previous) = previous_challenge {
                    snapshot.consume_login_challenges(&digest(previous));
                }
                if account.totp_secret.is_none() {
                    issue_browser_session(snapshot, &account, authentication, at, &return_url)
                } else {
                    issue_login_challenge(snapshot, &account, authentication, at, &return_url)
                }
            })
            .await?;
        Ok(login)
    }

    /// Unknown names verify against a dummy hash so they take as long as wrong passwords.
    async fn verify_sign_in_password(&self, name: &str, password: &str) -> AuthResult<Account> {
        let authentication = self.authentication()?;
        let (account, _) = self
            .transact_authentication(|snapshot, _| {
                Ok(snapshot.accounts.values().find(|a| a.name == name).cloned())
            })
            .await?;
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
            .ok_or_else(|| AuthError::new(401, "authentication_failed"))
    }

    pub async fn complete_login_challenge(
        &self,
        id: &str,
        binding: &str,
        totp: Option<&str>,
        recovery_code: Option<&str>,
    ) -> AuthResult<BrowserLogin> {
        let authentication = self.authentication()?;
        let (outcome, _) = self
            .transact_authentication(|snapshot, at| {
                let challenge = open_login_challenge(snapshot, authentication, id, binding, at)?;
                let factor = SecondFactor {
                    totp,
                    recovery_code,
                };
                redeem_login_challenge(snapshot, authentication, &challenge, factor, at)
            })
            .await?;
        outcome
    }

    pub async fn current_user(&self, dashboard_token: &str) -> AuthResult<User> {
        self.read_as_dashboard_user(dashboard_token, |_, account| Ok(User::from(account)))
            .await
    }

    pub async fn account_security(&self, dashboard_token: &str) -> AuthResult<AccountSecurity> {
        self.read_as_dashboard_user(dashboard_token, |snapshot, account| {
            Ok(account_security(snapshot, account))
        })
        .await
    }

    pub async fn list_users(&self, dashboard_token: &str) -> AuthResult<Vec<User>> {
        self.read_as_dashboard_user(dashboard_token, |snapshot, account| {
            require_administrator(account)?;
            Ok(snapshot.accounts.values().map(User::from).collect())
        })
        .await
    }

    /// Users list their own sessions; administrators may list any user's sessions.
    pub async fn list_browser_sessions(
        &self,
        dashboard_token: &str,
        user_id: Option<&str>,
    ) -> AuthResult<Vec<Session>> {
        self.read_as_dashboard_user(dashboard_token, |snapshot, account| {
            let target = user_id.unwrap_or(&account.user_id);
            if target != account.user_id {
                require_administrator(account)?;
            }
            Ok(snapshot
                .browser_sessions
                .values()
                .filter(|session| session.user_id == target)
                .map(|session| Session {
                    id: session.id.clone(),
                    user_id: session.user_id.clone(),
                    created_at: timestamp(session.created_at),
                    expires_at: timestamp(session.expires_at),
                    revoked: session.revoked,
                })
                .collect())
        })
        .await
    }

    /// Revoke a browser session or OAuth access token and publish the authentication change.
    pub async fn logout(&self, token: &str) -> AuthResult<()> {
        self.authentication()?;
        let hash = digest(token);
        let (version, mut hub) = self
            .transact_authentication(|snapshot, _| {
                let mut revoked = snapshot.revoke_browser_session_by_token(&hash);
                let id = data_encoding::HEXLOWER.encode(&hash);
                if let Some(token) = snapshot.oauth_access_tokens.get_mut(&id) {
                    revoked |= !token.revoked;
                    token.revoked = true;
                }
                if revoked {
                    snapshot.authentication_version += 1;
                }
                Ok(snapshot.authentication_version as u64)
            })
            .await?;
        hub.publish_authentication_version(version);
        Ok(())
    }

    async fn read_as_dashboard_user<R>(
        &self,
        dashboard_token: &str,
        read: impl FnOnce(&AuthenticationSnapshot, &Account) -> AuthResult<R>,
    ) -> AuthResult<R> {
        self.authentication()?;
        let (result, _) = self
            .transact_authentication(|snapshot, at| {
                let account = authenticate_dashboard(snapshot, dashboard_token, at)?;
                read(snapshot, account)
            })
            .await?;
        Ok(result)
    }

    /// Return only to Core itself or a registered hostname, over HTTPS on port 443.
    async fn login_return_url(&self, return_url: Option<&str>) -> AuthResult<String> {
        let invalid = || AuthError::new(400, "return_url_invalid");
        let default = format!("https://{}/", self.0.config.hostname);
        let url = reqwest::Url::parse(return_url.unwrap_or(&default)).map_err(|_| invalid())?;
        let hub = self.0.hub.lock().await;
        let known_host = url.host_str().is_some_and(|host| {
            host == self.0.config.hostname
                || hub
                    .registrations
                    .values()
                    .any(|registration| registration.route.hostname == host)
        });
        let plain_https = url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.port_or_known_default() == Some(443);
        if !(known_host && plain_https) {
            return Err(invalid());
        }
        Ok(url.to_string())
    }
}

struct SecondFactor<'a> {
    totp: Option<&'a str>,
    recovery_code: Option<&'a str>,
}

/// Verify the second factor on a copy of the snapshot and issue the browser session. A wrong
/// factor is returned as the inner error and commits only the challenge's attempt counter.
fn redeem_login_challenge(
    snapshot: &mut AuthenticationSnapshot,
    authentication: &Authentication,
    challenge: &LoginChallengeRecord,
    factor: SecondFactor,
    at: i64,
) -> AuthResult<AuthResult<BrowserLogin>> {
    let account = snapshot.accounts[&challenge.user_id].clone();
    let mut candidate = snapshot.clone();
    let verified = verify_second_factor(
        &mut candidate,
        &account,
        authentication,
        factor.totp,
        factor.recovery_code,
        at,
    );
    if let Err(error) = verified {
        if error.status == 401 {
            let attempted = snapshot.login_challenges.get_mut(&challenge.id);
            attempted.expect("open challenge").attempts += 1;
        }
        return Ok(Err(error));
    }
    let login = issue_browser_session(
        &mut candidate,
        &account,
        authentication,
        at,
        &challenge.return_url,
    )?;
    let redeemed = candidate.login_challenges.get_mut(&challenge.id);
    redeemed.expect("open challenge").consumed = true;
    *snapshot = candidate;
    Ok(Ok(login))
}

/// A login challenge that is bound to `binding`, unexpired, unconsumed, and still has attempts.
fn open_login_challenge(
    snapshot: &AuthenticationSnapshot,
    authentication: &Authentication,
    id: &str,
    binding: &str,
    at: i64,
) -> AuthResult<LoginChallengeRecord> {
    let unavailable = || AuthError::new(409, "challenge_unavailable");
    let challenge = snapshot
        .login_challenges
        .get(id)
        .filter(|challenge| bool::from(challenge.binding_hash.ct_eq(&digest(binding))))
        .cloned()
        .ok_or_else(unavailable)?;
    snapshot
        .accounts
        .get(&challenge.user_id)
        .filter(|account| {
            account.enabled && account.credential_generation == challenge.credential_generation
        })
        .ok_or_else(unavailable)?;
    if challenge.consumed || challenge.expires_at <= at {
        return Err(unavailable());
    }
    if challenge.attempts >= i64::from(authentication.policy.challenge_attempts) {
        return Err(AuthError::new(429, "authentication_limit"));
    }
    Ok(challenge)
}
