//! OAuth client assertions. Access tokens themselves are opaque SQLite credentials.
use super::{OAuthClientMetadata, OAuthTokenRequest};
use crate::authentication::{AuthError, AuthResult};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::Jwk};
use serde::Deserialize;
use serde_json::Value;

pub(crate) const SIGNING_ALGORITHMS: &[&str] = &["RS256", "PS256", "ES256", "ES384", "EdDSA"];
fn invalid() -> AuthError {
    AuthError::new(401, "invalid_client")
}

#[derive(Clone, Deserialize)]
pub(crate) struct ClientAssertion {
    pub iss: String,
    pub sub: String,
    pub aud: Value,
    pub exp: i64,
    pub jti: String,
    pub iat: Option<i64>,
    pub nbf: Option<i64>,
}
impl OAuthClientMetadata {
    pub(crate) fn authenticate(
        &self,
        request: &OAuthTokenRequest,
        keys: Option<&Value>,
        issuer: &str,
        at: i64,
    ) -> AuthResult<Option<ClientAssertion>> {
        self.validate_client(&request.client_id, &request.redirect_uri)
            .map_err(|_| invalid())?;
        match self.token_endpoint_auth_method.as_str() {
            "none"
                if request.client_assertion.is_none()
                    && request.client_assertion_type.is_none() =>
            {
                Ok(None)
            }
            "private_key_jwt"
                if request.client_assertion_type.as_deref()
                    == Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer") =>
            {
                verify_assertion(request, keys.ok_or_else(invalid)?, issuer, at).map(Some)
            }
            _ => Err(invalid()),
        }
    }
}
fn verify_assertion(
    request: &OAuthTokenRequest,
    keys: &Value,
    issuer: &str,
    at: i64,
) -> AuthResult<ClientAssertion> {
    let encoded = request
        .client_assertion
        .as_deref()
        .filter(|v| v.len() <= 8192)
        .ok_or_else(invalid)?;
    let header = decode_header(encoded).map_err(|_| invalid())?;
    if !matches!(
        header.alg,
        Algorithm::RS256
            | Algorithm::PS256
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    ) || header.crit.as_ref().is_some_and(|v| !v.is_empty())
        || header.enc.is_some()
        || header.jku.is_some()
        || header.jwk.is_some()
        || header.x5u.is_some()
    {
        return Err(invalid());
    }
    let algorithm = serde_json::to_value(header.alg).map_err(|_| invalid())?;
    let candidates = keys
        .get("keys")
        .and_then(Value::as_array)
        .filter(|keys| !keys.is_empty() && keys.len() <= 32)
        .ok_or_else(invalid)?;
    let selected: Vec<_> = candidates
        .iter()
        .filter(|key| {
            header
                .kid
                .as_deref()
                .is_none_or(|kid| key.get("kid").and_then(Value::as_str) == Some(kid))
                && key.get("alg").is_none_or(|alg| *alg == algorithm)
                && key.get("use").is_none_or(|usage| usage == "sig")
                && key.get("key_ops").is_none_or(|ops| {
                    ops.as_array()
                        .is_some_and(|ops| ops.iter().any(|op| op == "verify"))
                })
        })
        .collect();
    if selected.len() != 1 {
        return Err(invalid());
    }
    let raw = selected[0];
    if raw.get("kty").is_some_and(|kty| kty == "oct")
        || ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
            .iter()
            .any(|field| raw.get(*field).is_some())
    {
        return Err(invalid());
    }
    let key: Jwk = serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
    let key = DecodingKey::from_jwk(&key).map_err(|_| invalid())?;
    let mut validation = Validation::new(header.alg);
    // Use Core's clock for all expiry checks, including deterministic expiry tests.
    validation.validate_exp = false;
    validation.validate_aud = false;
    let claims = decode::<ClientAssertion>(encoded, &key, &validation)
        .map_err(|_| invalid())?
        .claims;
    let endpoint = format!("{issuer}/oauth/token");
    let audience = |value: &Value| {
        value
            .as_str()
            .is_some_and(|aud| aud == issuer || aud == endpoint)
    };
    let audience_valid = audience(&claims.aud)
        || claims
            .aud
            .as_array()
            .is_some_and(|aud| aud.iter().any(audience));
    if claims.iss != request.client_id
        || claims.sub != request.client_id
        || !audience_valid
        || claims.exp <= at
        || claims.exp > at + 300
        || claims
            .iat
            .is_some_and(|iat| iat > at + 30 || iat > claims.exp)
        || claims
            .nbf
            .is_some_and(|nbf| nbf > at + 30 || nbf > claims.exp)
        || claims.jti.is_empty()
        || claims.jti.len() > 200
        || claims.jti.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    Ok(claims)
}
