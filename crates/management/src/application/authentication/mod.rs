//! Authentication runtime shared by sign-in, account commands and installations.
mod encryption;
mod idempotency;
mod passwords;
mod second_factor;
pub(crate) use idempotency::*;
pub(crate) use passwords::Passwords;
pub(crate) use second_factor::*;

use super::InterconnectHub;
use crate::{
    Core,
    authentication::*,
    persistence::{Account, AuthenticationSnapshot},
};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::time::UNIX_EPOCH;
use tokio::sync::MutexGuard;
use zeroize::Zeroizing;

const KEY_CHECK_CONTEXT: &str = "authentication-key";
const KEY_CHECK_PLAINTEXT: &[u8] = b"Waymark authentication";

/// Configured once by `initialize_authentication`.
pub(crate) struct Authentication {
    pub policy: AuthenticationPolicy,
    pub key: EncryptionKey,
    pub passwords: Passwords,
}

pub(crate) fn now(service: &Core) -> i64 {
    service
        .0
        .now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after Unix epoch")
        .as_secs() as i64
}
pub(crate) fn timestamp(seconds: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .expect("validated deadline")
        .format(&time::format_description::well_known::Rfc3339)
        .expect("RFC3339")
}
/// A random 256-bit opaque token, Base64URL-encoded.
pub(crate) fn token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    data_encoding::BASE64URL_NOPAD.encode(&bytes)
}
/// Unkeyed SHA-256, for high-entropy tokens stored only as digests.
pub(crate) fn digest(value: &str) -> Vec<u8> {
    Sha256::digest(value.as_bytes()).to_vec()
}

impl From<&Account> for User {
    fn from(account: &Account) -> Self {
        User {
            id: account.user_id.clone(),
            name: account.name.clone(),
            admin: account.admin,
            disabled: !account.enabled,
        }
    }
}

impl Core {
    pub(crate) fn authentication(&self) -> AuthResult<&Authentication> {
        self.ensure_running()?;
        self.0
            .authentication
            .get()
            .ok_or_else(AuthError::unavailable)
    }

    /// Run `change` in one authentication transaction while holding the hub, so writes are
    /// ordered with the notifications they cause. Returns the hub guard for those notifications.
    pub(crate) async fn transact_authentication<R>(
        &self,
        change: impl FnOnce(&mut AuthenticationSnapshot, i64) -> AuthResult<R>,
    ) -> AuthResult<(R, MutexGuard<'_, InterconnectHub>)> {
        let hub = self.0.hub.lock().await;
        let at = now(self);
        let result = self
            .0
            .store
            .transact_authentication(at, |snapshot| change(snapshot, at))
            .await?;
        Ok((result, hub))
    }

    /// Configure authentication and initialize a new database once. Core prints a returned password
    /// in startup output. Existing accounts never receive a replacement password on startup.
    pub async fn initialize_authentication(
        &self,
        key: EncryptionKey,
        policy: AuthenticationPolicy,
    ) -> AuthResult<Option<BootstrapAccount>> {
        self.ensure_not_initialized()?;
        policy.validate()?;
        let length = policy.minimum_password_length.max(43);
        let password = Zeroizing::new(token().repeat(length.div_ceil(43))[..length].to_owned());
        let hash = passwords::hash_on_worker(password.clone(), None).await?;
        let authentication = Authentication {
            passwords: Passwords::new(policy.password_workers).await?,
            policy,
            key,
        };
        let _hub = self.0.hub.lock().await;
        self.ensure_not_initialized()?;
        let key_check = authentication
            .key
            .seal(KEY_CHECK_CONTEXT, KEY_CHECK_PLAINTEXT)?;
        let created = self
            .0
            .store
            .initialize_authentication(&hash, &key_check, |stored| {
                verify_key_check(&authentication.key, stored)
            })
            .await?;
        self.0
            .authentication
            .set(authentication)
            .map_err(|_| AuthError::unavailable())?;
        Ok(created.then(|| BootstrapAccount {
            name: "admin".into(),
            password,
        }))
    }

    fn ensure_not_initialized(&self) -> AuthResult<()> {
        self.ensure_running()?;
        if self.0.authentication.get().is_some() {
            return Err(AuthError::new(409, "authentication_already_configured"));
        }
        Ok(())
    }
}

/// An existing database must have been initialized with the same encryption key.
fn verify_key_check(key: &EncryptionKey, stored: &[u8]) -> AuthResult<()> {
    if key.unseal(KEY_CHECK_CONTEXT, stored)?.as_slice() == KEY_CHECK_PLAINTEXT {
        Ok(())
    } else {
        Err(AuthError::unavailable())
    }
}
