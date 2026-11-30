//! Argon2 password hashing on a bounded pool of blocking workers.
use crate::management::authentication::{AuthError, AuthResult, ErrorKind};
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
    pub async fn new(workers: usize) -> AuthResult<Self> {
        Ok(Self {
            workers: Arc::new(Semaphore::new(workers)),
            dummy_hash: hash_on_worker(Zeroizing::new(super::token()), None).await?,
        })
    }

    pub fn dummy_hash(&self) -> &str {
        &self.dummy_hash
    }

    pub async fn hash(&self, password: Zeroizing<String>) -> AuthResult<String> {
        let permit = self.acquire_worker()?;
        hash_on_worker(password, Some(permit)).await
    }

    pub async fn verify(&self, password: Zeroizing<String>, hash: String) -> AuthResult<bool> {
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
        .map_err(|_| failed())
    }

    fn acquire_worker(&self) -> AuthResult<OwnedSemaphorePermit> {
        self.workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| AuthError::new(ErrorKind::RateLimited, "authentication_limit"))
    }
}

/// Hash without a worker permit only during initialization, before requests are served.
pub(super) async fn hash_on_worker(
    password: Zeroizing<String>,
    permit: Option<OwnedSemaphorePermit>,
) -> AuthResult<String> {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Argon2::default()
            .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
            .map(|hash| hash.to_string())
            .map_err(|_| failed())
    })
    .await
    .map_err(|_| failed())?
}

fn failed() -> AuthError {
    AuthError::new(ErrorKind::Unavailable, "password_worker_failed")
}
