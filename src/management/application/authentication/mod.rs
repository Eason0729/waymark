//! Authentication runtime shared by sign-in, account commands and installations.
mod encryption;
mod passwords;
mod second_factor;
pub(crate) use passwords::Passwords;
pub(crate) use second_factor::*;

use super::InterconnectHub;
use crate::management::{
    Core,
    authentication::*,
    persistence::{Account, AuthTx},
};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::time::UNIX_EPOCH;
use tokio::sync::MutexGuard;
use zeroize::Zeroizing;

const KEY_CHECK_CONTEXT: &str = "authentication-key";
const KEY_CHECK_PLAINTEXT: &[u8] = b"Waymark authentication";

/// An open authentication write transaction and the hub it holds.
pub(crate) struct Write<'a> {
    pub tx: AuthTx,
    pub at: i64,
    pub hub: MutexGuard<'a, InterconnectHub>,
}
impl Write<'_> {
    pub(crate) async fn commit(self) -> AuthResult<()> {
        self.tx.commit().await
    }
}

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
        .unwrap_or_default()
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

    /// Begin an authentication write. It holds the hub, so writes are ordered with the
    /// notifications they cause.
    pub(crate) async fn write_authentication(&self) -> AuthResult<Write<'_>> {
        self.authentication()?;
        let hub = self.0.hub.lock().await;
        let at = now(self);
        let tx = self.0.store.write_authentication(at).await?;
        Ok(Write { tx, at, hub })
    }

    /// Read authentication state in one SQLite snapshot, without the hub.
    pub(crate) async fn read_authentication(&self) -> AuthResult<(AuthTx, i64)> {
        self.authentication()?;
        let tx = self.0.store.read_authentication().await?;
        Ok((tx, now(self)))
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
        let mut password = Zeroizing::new(String::with_capacity(length + 43));
        while password.len() < length {
            password.push_str(&Zeroizing::new(token()));
        }
        password.truncate(length);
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
            return Err(AuthError::new(
                ErrorKind::Conflict,
                "authentication_already_configured",
            ));
        }
        Ok(())
    }
}

/// An existing database must have been initialized with the same encryption key.
fn verify_key_check(key: &EncryptionKey, stored: &[u8]) -> AuthResult<()> {
    if key.unseal(KEY_CHECK_CONTEXT, stored)?.as_slice() == KEY_CHECK_PLAINTEXT {
        Ok(())
    } else {
        Err(AuthError::new(ErrorKind::Unavailable, "encryption_failed"))
    }
}
