//! Core authentication: on each Interconnect upgrade, Core proves that it holds the
//! installation secret it issued, by answering the client's challenge with an HMAC.
//! A recorded proof does not answer a later challenge.
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Upgrade request header carrying the client's challenge.
pub const CHALLENGE_HEADER: &str = "waymark-core-challenge";
/// Upgrade response header carrying Core's proof.
pub const PROOF_HEADER: &str = "waymark-core-proof";
/// A challenge encodes 32 random bytes, which is 43 Base64URL characters.
const CHALLENGE_LENGTH: usize = 43;

/// A fresh challenge for one upgrade request.
pub fn challenge() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("operating system random number generator");
    data_encoding::BASE64URL_NOPAD.encode(&bytes)
}

/// Whether `value` has the form [`challenge`] produces.
pub fn is_challenge(value: &str) -> bool {
    value.len() == CHALLENGE_LENGTH
        && data_encoding::BASE64URL_NOPAD
            .decode(value.as_bytes())
            .is_ok()
}

/// Core's answer to `challenge`.
pub fn proof(installation_secret: &str, challenge: &str) -> String {
    data_encoding::BASE64URL_NOPAD
        .encode(&mac(installation_secret, challenge).finalize().into_bytes())
}

/// Whether `proof` answers `challenge` under `installation_secret`, compared in constant time.
pub fn verify(installation_secret: &str, challenge: &str, proof: &str) -> bool {
    data_encoding::BASE64URL_NOPAD
        .decode(proof.as_bytes())
        .is_ok_and(|proof| {
            mac(installation_secret, challenge)
                .verify_slice(&proof)
                .is_ok()
        })
}

fn mac(installation_secret: &str, challenge: &str) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(installation_secret.as_bytes()).expect("HMAC key");
    mac.update(challenge.as_bytes());
    mac
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_installation_secret_answers_the_challenge() {
        let challenge = challenge();
        assert!(is_challenge(&challenge));
        let proof = proof("secret", &challenge);
        assert!(verify("secret", &challenge, &proof));
        assert!(!verify("other", &challenge, &proof));
        assert!(!verify("secret", &super::challenge(), &proof));
        assert!(!verify("secret", &challenge, &proof[1..]));
        assert!(!verify("secret", &challenge, "not Base64"));
    }

    #[test]
    fn a_challenge_is_43_base64url_characters() {
        assert!(!is_challenge(""));
        assert!(!is_challenge(&"A".repeat(44)));
        assert!(!is_challenge(&"+".repeat(43)));
    }
}
