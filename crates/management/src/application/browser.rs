//! Central browser sessions; issuance and revocation share account transactions.
use super::{
    authentication::{consume_factor, digest, now, security, timestamp, token, user},
    state::id,
};
use crate::{
    Core,
    authentication::*,
    persistence::{Account, AuthenticationState, BrowserSession, LoginChallengeRecord},
};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) fn acting<'a>(
    s: &'a AuthenticationState,
    token: &str,
    at: i64,
) -> AuthResult<&'a Account> {
    let hash = digest(token);
    let session = s
        .browser_session
        .values()
        .find(|v| !v.revoked && v.expires_at > at && bool::from(v.token_hash.ct_eq(&hash)))
        .ok_or_else(|| AuthError::new(401, "session_invalid"))?;
    s.accounts
        .get(&session.user_id)
        .filter(|a| a.enabled)
        .ok_or_else(|| AuthError::new(401, "session_invalid"))
}
fn issue(
    s: &mut AuthenticationState,
    a: &Account,
    config: &AuthenticationConfig,
    at: i64,
    return_url: &str,
) -> AuthResult<BrowserLogin> {
    if s.browser_session.len() >= config.maximum_records {
        return Err(AuthError::new(429, "authentication_limit"));
    }
    let secret = Zeroizing::new(token());
    let session = BrowserSession {
        id: id(),
        user_id: a.user_id.clone(),
        token_hash: digest(&secret),
        created_at: at,
        expires_at: at + config.session_lifetime.as_secs() as i64,
        revoked: false,
    };
    let body = serde_json::to_value(SessionInfo {
        user: user(a),
        session_id: session.id.clone(),
        expires_at: timestamp(session.expires_at),
        redirect_url: return_url.to_owned(),
    })
    .map_err(|_| AuthError::unavailable())?;
    s.browser_session.insert(session.id.clone(), session);
    Ok(BrowserLogin {
        body,
        session_token: Some(secret),
        challenge_token: None,
    })
}
pub(crate) fn revoke(
    s: &mut AuthenticationState,
    actor: &Account,
    id: &str,
    request: &str,
) -> AuthResult<Value> {
    let session = s
        .browser_session
        .get_mut(id)
        .filter(|v| v.user_id == actor.user_id || actor.admin)
        .ok_or_else(|| AuthError::new(404, "session_unknown"))?;
    let status = if session.revoked {
        "already_applied"
    } else {
        session.revoked = true;
        "applied"
    };
    Ok(json!({"request_id":request,"status":status}))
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
    pub async fn sign_in_with_return_url(
        &self,
        name: &str,
        password: &str,
        previous_challenge: Option<&str>,
        return_url: Option<&str>,
    ) -> AuthResult<BrowserLogin> {
        let return_url = self.login_return_url(return_url).await?;
        let auth = self.authentication()?;
        if name.len() > 200 || password.len() > 4096 {
            return Err(AuthError::new(401, "authentication_failed"));
        }
        let initial = {
            let _guard = self.0.state.lock().await;
            self.0
                .store
                .with_authentication(now(self), |s| {
                    Ok(s.accounts.values().find(|a| a.name == name).cloned())
                })
                .await?
        };
        let hash = initial
            .as_ref()
            .map(|a| a.password_hash.clone())
            .unwrap_or_else(|| auth.dummy_hash.clone());
        let valid = self
            .verify_password(Zeroizing::new(password.to_owned()), hash)
            .await?;
        let Some(initial) = initial.filter(|a| valid && a.enabled) else {
            return Err(AuthError::new(401, "authentication_failed"));
        };
        let _guard = self.0.state.lock().await;
        let at = now(self);
        self.0
            .store
            .with_authentication(now(self), |s| {
                let a = s
                    .accounts
                    .get(&initial.user_id)
                    .filter(|a| {
                        a.enabled
                            && a.password_hash == initial.password_hash
                            && a.configuration == initial.configuration
                    })
                    .cloned()
                    .ok_or_else(|| AuthError::new(401, "authentication_failed"))?;
                if let Some(previous) = previous_challenge {
                    let hash = digest(previous);
                    for c in s
                        .login_challenge
                        .values_mut()
                        .filter(|c| c.binding_hash == hash)
                    {
                        c.consumed = true;
                    }
                }
                if a.totp_secret.is_none() {
                    return issue(s, &a, &auth.config, at, &return_url);
                }
                if s.login_challenge.len() >= auth.config.maximum_records {
                    return Err(AuthError::new(429, "authentication_limit"));
                }
                let secret = Zeroizing::new(token());
                let c = LoginChallengeRecord {
                    id: id(),
                    user_id: a.user_id.clone(),
                    binding_hash: digest(&secret),
                    configuration: a.configuration,
                    expires_at: at + auth.config.challenge_lifetime.as_secs() as i64,
                    attempts: 0,
                    consumed: false,
                    return_url: return_url.clone(),
                };
                let methods = if security(s, &a).recovery_codes_remaining == 0 {
                    vec!["totp"]
                } else {
                    vec!["totp", "recovery_code"]
                };
                let body = serde_json::to_value(LoginChallenge {
                    challenge_id: c.id.clone(),
                    expires_at: timestamp(c.expires_at),
                    methods: methods.into_iter().map(str::to_owned).collect(),
                })
                .map_err(|_| AuthError::unavailable())?;
                s.login_challenge.insert(c.id.clone(), c);
                Ok(BrowserLogin {
                    body,
                    session_token: None,
                    challenge_token: Some(secret),
                })
            })
            .await
    }
    pub async fn complete_login_challenge(
        &self,
        id: &str,
        binding: &str,
        totp: Option<&str>,
        recovery: Option<&str>,
    ) -> AuthResult<BrowserLogin> {
        let auth = self.authentication()?;
        let _guard = self.0.state.lock().await;
        let at = now(self);
        self.0
            .store
            .with_authentication(now(self), |s| {
                let c = s
                    .login_challenge
                    .get(id)
                    .filter(|c| bool::from(c.binding_hash.ct_eq(&digest(binding))))
                    .cloned()
                    .ok_or_else(|| AuthError::new(409, "challenge_unavailable"))?;
                let a = s
                    .accounts
                    .get(&c.user_id)
                    .filter(|a| a.enabled && a.configuration == c.configuration)
                    .cloned()
                    .ok_or_else(|| AuthError::new(409, "challenge_unavailable"))?;
                if c.consumed || c.expires_at <= at {
                    return Err(AuthError::new(409, "challenge_unavailable"));
                }
                if c.attempts >= i64::from(auth.config.challenge_attempts) {
                    return Err(AuthError::new(429, "authentication_limit"));
                }
                let mut candidate = s.clone();
                if let Err(e) = consume_factor(&mut candidate, &a, &auth.config, totp, recovery, at)
                {
                    if e.status == 401 {
                        s.login_challenge.get_mut(id).expect("exists").attempts += 1;
                    }
                    return Ok(Err(e));
                }
                let result = issue(&mut candidate, &a, &auth.config, at, &c.return_url)?;
                candidate
                    .login_challenge
                    .get_mut(id)
                    .expect("exists")
                    .consumed = true;
                *s = candidate;
                Ok(Ok(result))
            })
            .await?
    }
    pub async fn current_user(&self, session: &str) -> AuthResult<User> {
        self.authentication()?;
        let _guard = self.0.state.lock().await;
        self.0
            .store
            .with_authentication(now(self), |s| Ok(user(acting(s, session, now(self))?)))
            .await
    }
    pub async fn account_security(&self, session: &str) -> AuthResult<AccountSecurity> {
        self.authentication()?;
        let _guard = self.0.state.lock().await;
        self.0
            .store
            .with_authentication(now(self), |s| {
                Ok(security(s, acting(s, session, now(self))?))
            })
            .await
    }
    pub async fn list_users(&self, session: &str) -> AuthResult<Vec<User>> {
        self.authentication()?;
        let _guard = self.0.state.lock().await;
        self.0
            .store
            .with_authentication(now(self), |s| {
                let a = acting(s, session, now(self))?;
                if !a.admin {
                    return Err(AuthError::new(403, "administrator_required"));
                }
                Ok(s.accounts.values().map(user).collect())
            })
            .await
    }
    pub async fn list_browser_sessions(
        &self,
        session: &str,
        user_id: Option<&str>,
    ) -> AuthResult<Vec<Session>> {
        self.authentication()?;
        let _guard = self.0.state.lock().await;
        self.0
            .store
            .with_authentication(now(self), |s| {
                let a = acting(s, session, now(self))?;
                let target = user_id.unwrap_or(&a.user_id);
                if target != a.user_id && !a.admin {
                    return Err(AuthError::new(403, "administrator_required"));
                }
                Ok(s.browser_session
                    .values()
                    .filter(|v| v.user_id == target)
                    .map(|v| Session {
                        id: v.id.clone(),
                        user_id: v.user_id.clone(),
                        created_at: timestamp(v.created_at),
                        expires_at: timestamp(v.expires_at),
                        revoked: v.revoked,
                    })
                    .collect())
            })
            .await
    }
    pub async fn logout(&self, session: &str) -> AuthResult<()> {
        self.authentication()?;
        let mut coordinator = self.0.state.lock().await;
        let revision = self
            .0
            .store
            .with_authentication(now(self), |s| {
                let hash = digest(session);
                let mut changed = false;
                for v in s
                    .browser_session
                    .values_mut()
                    .filter(|v| v.token_hash == hash && !v.revoked)
                {
                    v.revoked = true;
                    changed = true;
                }
                if changed {
                    s.authentication_version += 1;
                }
                Ok(s.authentication_version)
            })
            .await?;
        if revision as u64 > coordinator.authentication_version {
            coordinator.authentication_version = revision as u64;
            Self::notify_authentication(&mut coordinator);
        }
        Ok(())
    }
}

impl Core {
    async fn login_return_url(&self, return_url: Option<&str>) -> AuthResult<String> {
        let default = format!("https://{}/", self.0.config.hostname);
        let url = reqwest::Url::parse(return_url.unwrap_or(&default))
            .map_err(|_| AuthError::new(400, "return_url_invalid"))?;
        let state = self.0.state.lock().await;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port_or_known_default() != Some(443)
            || !url.host_str().is_some_and(|host| {
                host == self.0.config.hostname
                    || state
                        .registrations
                        .values()
                        .any(|d| d.route.hostname == host)
            })
        {
            return Err(AuthError::new(400, "return_url_invalid"));
        }
        Ok(url.to_string())
    }
}
