//! Authentication runtime shared by sign-in, account commands and installations.
mod encryption;
mod passwords;
mod second_factor;
mod totp_backoff;
pub(crate) use passwords::Passwords;
pub(crate) use second_factor::*;

use crate::management::{
    Core,
    authentication::*,
    domain::account::Account,
    error::{Error, Result},
};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::time::UNIX_EPOCH;
use zeroize::Zeroizing;

const KEY_CHECK_CONTEXT: &str = "authentication-key";
const KEY_CHECK_PLAINTEXT: &[u8] = b"Waymark authentication";

pub(crate) struct Authentication {
    pub policy: AuthenticationPolicy,
    pub key: EncryptionKey,
    pub passwords: Passwords,
    pub totp_backoff: totp_backoff::TotpBackoff,
}

impl Authentication {
    pub(crate) async fn new(key: EncryptionKey, policy: AuthenticationPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            passwords: Passwords::new(policy.password_workers).await?,
            policy,
            key,
            totp_backoff: Default::default(),
        })
    }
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
    /// Authentication, while Core runs.
    pub(crate) fn authentication(&self) -> Result<&Authentication> {
        self.ensure_running()?;
        Ok(&self.0.authentication)
    }

    /// Initialize a new database once with an administrator, whose password is returned, or
    /// check that an existing one was initialized with the same encryption key.
    pub(super) async fn initialize_authentication(&self) -> Result<Option<BootstrapAccount>> {
        let authentication = &self.0.authentication;
        let length = authentication.policy.minimum_password_length.max(43);
        let mut password = Zeroizing::new(String::with_capacity(length + 43));
        while password.len() < length {
            password.push_str(&Zeroizing::new(token()));
        }
        password.truncate(length);
        let hash = passwords::hash_on_worker(password.clone(), None).await?;
        let write = self.write().await?;
        let key_check = authentication
            .key
            .seal(KEY_CHECK_CONTEXT, KEY_CHECK_PLAINTEXT)?;
        let created = write
            .tx
            .initialize_authentication(&hash, &key_check, |stored| {
                verify_key_check(&authentication.key, stored)
            })
            .await?;
        write.commit().await?;
        Ok(created.then(|| BootstrapAccount {
            name: "admin".into(),
            password,
        }))
    }
}

/// An existing database must have been initialized with the same encryption key.
fn verify_key_check(key: &EncryptionKey, stored: &[u8]) -> Result<()> {
    if key.unseal(KEY_CHECK_CONTEXT, stored)?.as_slice() == KEY_CHECK_PLAINTEXT {
        Ok(())
    } else {
        Err(Error::EncryptionFailed)
    }
}
