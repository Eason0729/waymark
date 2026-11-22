use super::{OAuthAuthorizationRequest, OAuthClientMetadata};
use crate::management::authentication::{AuthError, AuthResult, ErrorKind};
use reqwest::Url;

fn has_userinfo(raw: &str) -> bool {
    raw.split_once("://").is_some_and(|(_, rest)| {
        rest.split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .contains('@')
    })
}

pub(super) fn https_url(raw: &str) -> AuthResult<Url> {
    let invalid = || AuthError::new(ErrorKind::InvalidRequest, "oauth_url_invalid");
    if has_userinfo(raw)
        || raw.len() > 2048
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid());
    }
    let url = Url::parse(raw).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
    {
        return Err(invalid());
    }
    Ok(url)
}

/// The Client ID Metadata Document draft allows any port; port 443 alone keeps the fetch from
/// probing other public ports.
pub(super) fn client_url(raw: &str) -> AuthResult<Url> {
    let url = https_url(raw)?;
    if url.port_or_known_default() != Some(443) {
        return Err(AuthError::new(
            ErrorKind::InvalidRequest,
            "oauth_client_invalid",
        ));
    }
    let authority = raw.split_once("://").map(|(_, value)| value).unwrap_or("");
    let path_start = authority
        .find(['/', '?', '#'])
        .filter(|index| authority.as_bytes()[*index] == b'/')
        .ok_or_else(|| AuthError::new(ErrorKind::InvalidRequest, "oauth_client_invalid"))?;
    let path = &authority[path_start..];
    let has_dot = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .split('/')
        .any(|part| {
            let decoded = part.to_ascii_lowercase().replace("%2e", ".");
            decoded == "." || decoded == ".."
        });
    if has_dot {
        return Err(AuthError::new(
            ErrorKind::InvalidRequest,
            "oauth_client_invalid",
        ));
    }
    Ok(url)
}

fn redirect_url(raw: &str) -> AuthResult<Url> {
    let invalid = || AuthError::new(ErrorKind::InvalidRequest, "oauth_redirect_invalid");
    let url = Url::parse(raw).map_err(|_| invalid())?;
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let valid = !has_userinfo(raw)
        && raw.len() <= 2048
        && !raw.contains('\\')
        && !raw.chars().any(|c| c.is_control() || c.is_whitespace())
        && (url.scheme() == "https" || url.scheme() == "http" && loopback)
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && !url.query_pairs().any(|(key, _)| {
            matches!(
                key.as_ref(),
                "code" | "state" | "error" | "iss" | "error_description"
            )
        });
    if !valid {
        return Err(invalid());
    }
    Ok(url)
}

fn rejected(client_id: &str, cause: &str) -> AuthError {
    tracing::warn!(client_id, cause, "Client metadata rejected");
    AuthError::new(ErrorKind::InvalidRequest, "oauth_client_invalid")
}

impl OAuthClientMetadata {
    /// Match the client identity and an exact registered callback before any redirect.
    pub fn validate(&self, request: &OAuthAuthorizationRequest) -> AuthResult<()> {
        self.validate_client(&request.client_id, &request.redirect_uri)
    }

    pub(crate) fn validate_client(&self, client_id: &str, redirect_uri: &str) -> AuthResult<()> {
        if self.client_id != client_id {
            return Err(rejected(client_id, "client_id differs from the metadata"));
        }
        if !self.redirect_uris.iter().any(|uri| uri == redirect_uri) {
            return Err(rejected(client_id, "redirect_uri is not registered"));
        }
        self.validate_metadata()
    }

    /// A public authorization code client with valid callbacks and name.
    pub(super) fn validate_metadata(&self) -> AuthResult<()> {
        let invalid = |cause: &str| rejected(&self.client_id, cause);
        if self.redirect_uris.is_empty() || self.redirect_uris.len() > 32 {
            return Err(invalid("redirect_uris is empty or too long"));
        }
        if self.additional.contains_key("client_secret")
            || self.additional.contains_key("client_secret_expires_at")
        {
            return Err(invalid("confidential client"));
        }
        for uri in &self.redirect_uris {
            redirect_url(uri)?;
        }
        if !self.public_client() {
            return Err(invalid(
                "token endpoint authentication method none is unsupported",
            ));
        }
        if self
            .grant_types
            .as_ref()
            .is_some_and(|types| !types.iter().any(|t| t == "authorization_code"))
            || self
                .response_types
                .as_ref()
                .is_some_and(|types| !types.iter().any(|t| t == "code"))
        {
            return Err(invalid("authorization code flow is unsupported"));
        }
        if self.client_name.as_ref().is_some_and(|name| {
            name.len() > 200 || name.trim().is_empty() || name.chars().any(char::is_control)
        }) {
            return Err(invalid("client_name is invalid"));
        }
        Ok(())
    }

    /// Token requests carry no client authentication. A client may prefer another method in
    /// `token_endpoint_auth_method` and still list `none` in `token_endpoint_auth_methods_supported`;
    /// the method is chosen from the intersection with the server metadata.
    fn public_client(&self) -> bool {
        self.token_endpoint_auth_method == "none"
            || self
                .additional
                .get("token_endpoint_auth_methods_supported")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|methods| methods.iter().any(|method| method == "none"))
    }
}

impl OAuthAuthorizationRequest {
    /// Validate the request and return the label of its resource under `zone`.
    pub(crate) fn validate(&self, zone: &str) -> AuthResult<String> {
        if self.response_type != "code" {
            return Err(AuthError::new(
                ErrorKind::InvalidRequest,
                "unsupported_response_type",
            ));
        }
        if self
            .scope
            .as_deref()
            .unwrap_or("mcp")
            .split(' ')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            != ["mcp"]
        {
            return Err(AuthError::new(ErrorKind::InvalidRequest, "invalid_scope"));
        }
        if self.state.as_ref().is_some_and(|state| state.len() > 2048)
            || self.code_challenge_method != "S256"
            || self.code_challenge.len() != 43
            || data_encoding::BASE64URL_NOPAD
                .decode(self.code_challenge.as_bytes())
                .is_err()
        {
            return Err(AuthError::new(ErrorKind::InvalidRequest, "invalid_request"));
        }
        label(&self.resource, zone)
    }

    pub(crate) fn error_redirect(&self, error: &str) -> String {
        callback(&self.redirect_uri, self.state.as_deref(), "error", error)
    }
}

/// The label of an MCP resource URL `https://{label}.{zone}/...`; a token covers every path
/// under that label.
pub(crate) fn label(raw: &str, zone: &str) -> AuthResult<String> {
    let invalid = || AuthError::new(ErrorKind::InvalidRequest, "invalid_target");
    let resource = https_url(raw).map_err(|_| invalid())?;
    if resource.query().is_some() || resource.port_or_known_default() != Some(443) {
        return Err(invalid());
    }
    crate::protocol::validation::canonical_path(resource.path()).map_err(|_| invalid())?;
    let label = resource
        .host_str()
        .and_then(|host| host.strip_suffix(&format!(".{zone}")))
        .ok_or_else(invalid)?;
    crate::protocol::validation::label(label).map_err(|_| invalid())?;
    Ok(label.to_owned())
}

pub(crate) fn callback(redirect_uri: &str, state: Option<&str>, key: &str, value: &str) -> String {
    let mut url = Url::parse(redirect_uri).expect("validated callback");
    url.query_pairs_mut().append_pair(key, value);
    if let Some(state) = state {
        url.query_pairs_mut().append_pair("state", state);
    }
    url.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> OAuthAuthorizationRequest {
        serde_json::from_value(serde_json::json!({
            "client_id": "https://client.example/metadata.json", "redirect_uri": "http://127.0.0.1:8765/callback",
            "response_type": "code", "resource": "https://app.example/mcp", "scope": "mcp",
            "code_challenge": data_encoding::BASE64URL_NOPAD.encode(&[42;32]), "code_challenge_method": "S256", "state": "request-state"
        })).unwrap()
    }
    fn metadata() -> OAuthClientMetadata {
        serde_json::from_value(serde_json::json!({"client_id":request().client_id,"redirect_uris":[request().redirect_uri]})).unwrap()
    }
    #[test]
    fn metadata_requires_literal_identity_and_registered_callback() {
        let request = request();
        assert!(metadata().validate(&request).is_ok());
        for field in ["client_id", "redirect_uri"] {
            let mut value = serde_json::to_value(&request).unwrap();
            value[field] = "https://untrusted.example/redirect".into();
            assert!(
                metadata()
                    .validate(&serde_json::from_value(value).unwrap())
                    .is_err()
            );
        }
        for client in [
            "https://client.example",
            "https://client.example?next=/metadata",
            "https://client.example/a/../metadata",
            "https://client.example/%2e/metadata",
            "https://client.example/.%2e/metadata",
            " https://client.example/metadata",
            "https://client.example/\nmetadata",
            "https://user@client.example/metadata",
            "https://@client.example/metadata",
            "https://client.example/metadata#fragment",
            "https://client.example:8443/metadata",
        ] {
            assert!(client_url(client).is_err(), "{client:?}");
        }
        assert!(client_url("https://client.example:443/metadata").is_ok());
        for uri in [
            "http://example.com/callback",
            "javascript:alert(1)",
            "https://x/cb#frag",
            "https://x/cb?code=old",
            "https://x/cb?state=old",
            "https://user@x/cb",
            "https://@x/cb",
            " https://x/cb",
        ] {
            assert!(redirect_url(uri).is_err(), "{uri}");
        }
        assert!(redirect_url("http://[::1]:8765/callback").is_ok());
    }
    #[test]
    fn pkce_scope_and_resource_are_validated() {
        assert_eq!(request().validate("example").unwrap(), "app");
        assert!(request().validate("other.example").is_err());
        for (field, values) in [
            ("response_type", vec!["token", ""]),
            ("scope", vec!["", "openid", "mcp extra", "mcp mcp"]),
            ("code_challenge_method", vec!["plain", "s256"]),
            (
                "code_challenge",
                vec![
                    "short",
                    "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
                ],
            ),
            (
                "resource",
                vec![
                    "http://app.example/mcp",
                    "https://app.example:444/mcp",
                    "https://app.example/mcp?q=1",
                    "https://app.example/mcp#frag",
                    "https://user@app.example/mcp",
                ],
            ),
        ] {
            for value in values {
                let mut json = serde_json::to_value(request()).unwrap();
                json[field] = value.into();
                assert!(
                    serde_json::from_value::<OAuthAuthorizationRequest>(json)
                        .unwrap()
                        .validate("example")
                        .is_err(),
                    "{field}={value}"
                );
            }
        }
        let mut root = request();
        root.resource = "https://app.example".into();
        assert_eq!(root.validate("example").unwrap(), "app");
    }
    #[test]
    fn only_public_clients_are_accepted() {
        let request = request();
        for extra in [
            serde_json::json!({"client_secret":null}),
            serde_json::json!({"token_endpoint_auth_method":"client_secret_basic"}),
            serde_json::json!({"token_endpoint_auth_method":"private_key_jwt"}),
            serde_json::json!({"response_types":["token"]}),
        ] {
            let mut value = serde_json::to_value(metadata()).unwrap();
            value
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            assert!(
                serde_json::from_value::<OAuthClientMetadata>(value)
                    .unwrap()
                    .validate(&request)
                    .is_err()
            );
        }
        assert!(metadata().validate(&request).is_ok());
    }
    #[test]
    fn a_client_listing_none_among_its_methods_is_public() {
        // ChatGPT's documents prefer private_key_jwt and also support none.
        for (client_id, redirect_uri) in [
            (
                "https://chatgpt.com/oauth/client.json",
                "https://chatgpt.com/connector_platform_oauth_redirect",
            ),
            (
                "https://chatgpt.com/oauth/abc123/client.json",
                "https://chatgpt.com/connector/oauth/abc123",
            ),
        ] {
            let document = |methods: serde_json::Value| -> OAuthClientMetadata {
                serde_json::from_value(serde_json::json!({
                    "client_id": client_id, "client_uri": "https://chatgpt.com/",
                    "redirect_uris": [redirect_uri], "token_endpoint_auth_method": "private_key_jwt",
                    "token_endpoint_auth_methods_supported": methods,
                    "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                    "client_name": "ChatGPT", "token_endpoint_auth_signing_alg": "RS256",
                    "jwks_uri": "https://chatgpt.com/oauth/jwks.json"
                }))
                .unwrap()
            };
            assert!(
                document(serde_json::json!(["none", "private_key_jwt"]))
                    .validate_client(client_id, redirect_uri)
                    .is_ok()
            );
            assert!(
                document(serde_json::json!(["private_key_jwt"]))
                    .validate_client(client_id, redirect_uri)
                    .is_err()
            );
        }
    }
}
