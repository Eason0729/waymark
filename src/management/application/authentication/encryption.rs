//! Authenticated encryption and keyed digests under the deployment's encryption key.
use crate::management::authentication::{AuthError, AuthResult, EncryptionKey, ErrorKind};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

const NONCE_LENGTH: usize = 24;

impl EncryptionKey {
    /// Encrypt `bytes` bound to `context`; the context must match when unsealing.
    pub(crate) fn seal(&self, context: &str, bytes: &[u8]) -> AuthResult<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LENGTH];
        OsRng.fill_bytes(&mut nonce);
        let payload = Payload {
            msg: bytes,
            aad: context.as_bytes(),
        };
        let ciphertext = self
            .cipher()?
            .encrypt(XNonce::from_slice(&nonce), payload)
            .map_err(|_| failed())?;
        Ok([nonce.as_slice(), &ciphertext].concat())
    }

    pub(crate) fn unseal(&self, context: &str, bytes: &[u8]) -> AuthResult<Zeroizing<Vec<u8>>> {
        if bytes.len() < NONCE_LENGTH {
            return Err(failed());
        }
        let (nonce, ciphertext) = bytes.split_at(NONCE_LENGTH);
        let payload = Payload {
            msg: ciphertext,
            aad: context.as_bytes(),
        };
        self.cipher()?
            .decrypt(XNonce::from_slice(nonce), payload)
            .map(Zeroizing::new)
            .map_err(|_| failed())
    }

    /// HMAC-SHA256, for secrets that are compared but never recovered, such as recovery codes.
    pub(crate) fn keyed_digest(&self, bytes: &[u8]) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.0.as_ref()).expect("HMAC key");
        mac.update(bytes);
        mac.finalize().into_bytes().to_vec()
    }

    /// The secret Core shares with `installation_id` for Core authentication.
    /// It is derived rather than stored, so it moves with the key.
    pub(crate) fn installation_secret(&self, installation_id: &str) -> String {
        let digest = self.keyed_digest(format!("installation_secret:{installation_id}").as_bytes());
        data_encoding::BASE64URL_NOPAD.encode(&digest)
    }

    fn cipher(&self) -> AuthResult<XChaCha20Poly1305> {
        XChaCha20Poly1305::new_from_slice(self.0.as_ref()).map_err(|_| failed())
    }
}

fn failed() -> AuthError {
    AuthError::new(ErrorKind::Unavailable, "encryption_failed")
}
