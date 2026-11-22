//! Dynamic Client Registration for public clients. The client ID encodes the registered
//! metadata, so Core stores nothing. Registration is open, so a client ID is trusted no more than
//! the metadata it encodes, which is validated again on each authorization request.
use super::{OAuthClientMetadata, OAuthClientRegistration};
use crate::management::authentication::{AuthError, AuthResult, ErrorKind};
use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};

/// Client IDs travel in authorization URLs and token requests.
const MAXIMUM_CLIENT_ID_BYTES: usize = 2048;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Encoded {
    #[serde(skip_serializing_if = "Option::is_none")]
    client_name: Option<String>,
    redirect_uris: Vec<String>,
}

/// The registered metadata with its client ID. The token endpoint takes no client
/// authentication, so the method is `none` whatever the client requested.
pub fn register_client(registration: OAuthClientRegistration) -> AuthResult<OAuthClientMetadata> {
    let encoded = Encoded {
        client_name: registration.client_name,
        redirect_uris: registration.redirect_uris,
    };
    let client_id = BASE64URL_NOPAD.encode(&serde_json::to_vec(&encoded).expect("JSON"));
    if client_id.len() > MAXIMUM_CLIENT_ID_BYTES {
        return Err(AuthError::new(
            ErrorKind::InvalidRequest,
            "invalid_client_metadata",
        ));
    }
    let metadata = OAuthClientMetadata {
        client_id,
        client_name: encoded.client_name,
        redirect_uris: encoded.redirect_uris,
        token_endpoint_auth_method: "none".into(),
        grant_types: registration.grant_types,
        response_types: registration.response_types,
        additional: Default::default(),
    };
    metadata.validate_metadata().map_err(|error| {
        let code = match error.code {
            "oauth_redirect_invalid" => "invalid_redirect_uri",
            _ => "invalid_client_metadata",
        };
        AuthError::new(ErrorKind::InvalidRequest, code)
    })?;
    Ok(OAuthClientMetadata {
        grant_types: Some(vec!["authorization_code".into()]),
        response_types: Some(vec!["code".into()]),
        ..metadata
    })
}

/// The metadata encoded in a client ID from [`register_client`].
pub fn registered_client_metadata(client_id: &str) -> AuthResult<OAuthClientMetadata> {
    let invalid = || AuthError::new(ErrorKind::InvalidRequest, "oauth_client_invalid");
    if client_id.len() > MAXIMUM_CLIENT_ID_BYTES {
        return Err(invalid());
    }
    let json = BASE64URL_NOPAD
        .decode(client_id.as_bytes())
        .map_err(|_| invalid())?;
    let encoded: Encoded = serde_json::from_slice(&json).map_err(|_| invalid())?;
    Ok(OAuthClientMetadata {
        client_id: client_id.into(),
        client_name: encoded.client_name,
        redirect_uris: encoded.redirect_uris,
        token_endpoint_auth_method: "none".into(),
        grant_types: None,
        response_types: None,
        additional: Default::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn registration(value: serde_json::Value) -> OAuthClientRegistration {
        serde_json::from_value(value).unwrap()
    }
    const CALLBACK: &str = "https://oauth-redirect.googleusercontent.com/r/project";

    #[test]
    fn client_id_encodes_the_registered_metadata() {
        let request = serde_json::json!({
            "client_name": "Gemini", "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["authorization_code", "refresh_token"], "scope": "openid",
        });
        let registered = register_client(registration(request.clone())).unwrap();
        assert_eq!(registered.token_endpoint_auth_method, "none");
        assert_eq!(
            registered.grant_types.as_deref(),
            Some(&["authorization_code".into()][..])
        );
        assert_eq!(
            registered.client_id,
            register_client(registration(request)).unwrap().client_id
        );
        let decoded = registered_client_metadata(&registered.client_id).unwrap();
        assert_eq!(decoded.client_name.as_deref(), Some("Gemini"));
        assert!(
            decoded
                .validate_client(&registered.client_id, CALLBACK)
                .is_ok()
        );
        assert!(
            decoded
                .validate_client(&registered.client_id, "https://other.example/callback")
                .is_err()
        );
    }

    #[test]
    fn invalid_registrations_and_client_ids_are_rejected() {
        for (request, code) in [
            (
                serde_json::json!({"redirect_uris": []}),
                "invalid_client_metadata",
            ),
            (
                serde_json::json!({"redirect_uris": ["http://example.com/callback"]}),
                "invalid_redirect_uri",
            ),
            (
                serde_json::json!({"redirect_uris": [CALLBACK], "grant_types": ["client_credentials"]}),
                "invalid_client_metadata",
            ),
            (
                serde_json::json!({"redirect_uris": [CALLBACK], "client_name": " "}),
                "invalid_client_metadata",
            ),
            (
                serde_json::json!({"redirect_uris": [format!("{CALLBACK}/{}", "a".repeat(1600))]}),
                "invalid_client_metadata",
            ),
        ] {
            let error = register_client(registration(request.clone()))
                .err()
                .unwrap();
            assert_eq!(error.code, code, "{request}");
        }
        let unknown = BASE64URL_NOPAD.encode(br#"{"redirect_uris":[],"jwks_uri":"x"}"#);
        for client_id in ["", "!", "e30", &unknown, &"A".repeat(4096)] {
            assert!(
                registered_client_metadata(client_id).is_err(),
                "{client_id}"
            );
        }
    }
}
