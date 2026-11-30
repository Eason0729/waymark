//! Argon2 password hashing on a bounded pool of blocking workers.
use crate::management::error::{Error, Result};
use argon2::{
    Argon2, PasswordHasher, PasswordVerifier,
    password_hash::{PasswordHash, SaltString, rand_core::OsRng},
};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

pub(crate) struct Passwords {
    workers: Arc<Semaphore>,
    /// Verified for unknown account names so sign-in takes the same time either way.
    dummy_hash: String,
}

impl Passwords {
    pub async fn new(workers: usize) -> Result<Self> {
        Ok(Self {
            workers: Arc::new(Semaphore::new(workers)),
            dummy_hash: hash_on_worker(Zeroizing::new(super::token()), None).await?,
        })
    }

    pub fn dummy_hash(&self) -> &str {
        &self.dummy_hash
    }

    pub async fn hash(&self, password: Zeroizing<String>) -> Result<String> {
        let permit = self.acquire_worker()?;
        hash_on_worker(password, Some(permit)).await
    }

    pub async fn verify(&self, password: Zeroizing<String>, hash: String) -> Result<bool> {
        let permit = self.acquire_worker()?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            PasswordHash::new(&hash).is_ok_and(|hash| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &hash)
                    .is_ok()
            })
        })
        .await
        .map_err(|_| Error::PasswordWorkerFailed)
    }

    fn acquire_worker(&self) -> Result<OwnedSemaphorePermit> {
        self.workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::AuthenticationLimit)
    }
}

/// Hash without a worker permit only during initialization, before requests are served.
pub(super) async fn hash_on_worker(
    password: Zeroizing<String>,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<String> {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Argon2::default()
            .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
            .map(|hash| hash.to_string())
            .map_err(|_| Error::PasswordWorkerFailed)
    })
    .await
    .map_err(|_| Error::PasswordWorkerFailed)?
}
