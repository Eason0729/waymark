use super::{OAuthAuthorizationRequest, OAuthClientMetadata};
use crate::authentication::{AuthError, AuthResult};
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
    let invalid = || AuthError::new(400, "oauth_url_invalid");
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

pub(super) fn client_url(raw: &str) -> AuthResult<Url> {
    let url = https_url(raw)?;
    let authority = raw.split_once("://").map(|(_, value)| value).unwrap_or("");
    let path_start = authority
        .find(['/', '?', '#'])
        .filter(|index| authority.as_bytes()[*index] == b'/')
        .ok_or_else(|| AuthError::new(400, "oauth_client_invalid"))?;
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
        return Err(AuthError::new(400, "oauth_client_invalid"));
    }
    Ok(url)
}

fn redirect_url(raw: &str) -> AuthResult<Url> {
    let invalid = || AuthError::new(400, "oauth_redirect_invalid");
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

impl OAuthClientMetadata {
    /// Match the document identity and an exact registered callback before any redirect.
    pub fn validate(&self, request: &OAuthAuthorizationRequest) -> AuthResult<()> {
        self.validate_client(&request.client_id, &request.redirect_uri)
    }

    pub(crate) fn validate_client(&self, client_id: &str, redirect_uri: &str) -> AuthResult<()> {
        client_url(client_id)?;
        if self.client_id != client_id
            || self.redirect_uris.is_empty()
            || self.redirect_uris.len() > 32
            || !self.redirect_uris.iter().any(|uri| uri == redirect_uri)
            || self.additional.contains_key("client_secret")
            || self.additional.contains_key("client_secret_expires_at")
        {
            return Err(AuthError::new(400, "oauth_client_invalid"));
        }
        for uri in &self.redirect_uris {
            redirect_url(uri)?;
        }
        let auth_method = match self.token_endpoint_auth_method.as_str() {
            "none" => true,
            "private_key_jwt" => {
                let inline = self.jwks.as_ref().is_some_and(|keys| {
                    keys.get("keys")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|keys| !keys.is_empty())
                });
                let remote = self
                    .jwks_uri
                    .as_deref()
                    .is_some_and(|uri| https_url(uri).is_ok());
                self.jwks.is_some() != self.jwks_uri.is_some() && (inline || remote)
            }
            _ => false,
        };
        if !auth_method
            || self
                .grant_types
                .as_ref()
                .is_some_and(|types| !types.iter().any(|t| t == "authorization_code"))
            || self
                .response_types
                .as_ref()
                .is_some_and(|types| !types.iter().any(|t| t == "code"))
            || self.client_name.as_ref().is_some_and(|name| {
                name.len() > 200 || name.trim().is_empty() || name.chars().any(char::is_control)
            })
        {
            return Err(AuthError::new(400, "oauth_client_invalid"));
        }
        Ok(())
    }
}

impl OAuthAuthorizationRequest {
    pub(crate) fn validate(&self) -> AuthResult<String> {
        if self.response_type != "code" {
            return Err(AuthError::new(400, "unsupported_response_type"));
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
            return Err(AuthError::new(400, "invalid_scope"));
        }
        if self.state.as_ref().is_some_and(|state| state.len() > 2048)
            || self.code_challenge_method != "S256"
            || self.code_challenge.len() != 43
            || data_encoding::BASE64URL_NOPAD
                .decode(self.code_challenge.as_bytes())
                .is_err()
        {
            return Err(AuthError::new(400, "invalid_request"));
        }
        service_address(&self.resource)
    }

    pub(crate) fn error_redirect(&self, error: &str) -> String {
        callback(&self.redirect_uri, self.state.as_deref(), "error", error)
    }
}

pub(crate) fn service_address(raw: &str) -> AuthResult<String> {
    let mut resource = https_url(raw).map_err(|_| AuthError::new(400, "invalid_target"))?;
    if resource.query().is_some() || resource.port_or_known_default() != Some(443) {
        return Err(AuthError::new(400, "invalid_target"));
    }
    let path = waymark_protocol::validation::canonical_path(resource.path())
        .map_err(|_| AuthError::new(400, "invalid_target"))?;
    resource.set_path(&path);
    Ok(resource.into())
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
        ] {
            assert!(client_url(client).is_err(), "{client:?}");
        }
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
        assert_eq!(request().validate().unwrap(), "https://app.example/mcp");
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
                        .validate()
                        .is_err(),
                    "{field}={value}"
                );
            }
        }
        let mut root = request();
        root.resource = "https://app.example".into();
        assert_eq!(root.validate().unwrap(), "https://app.example/");
    }
    #[test]
    fn public_and_asymmetric_clients_do_not_use_shared_secrets() {
        let request = request();
        for extra in [
            serde_json::json!({"client_secret":null}),
            serde_json::json!({"token_endpoint_auth_method":"client_secret_basic"}),
            serde_json::json!({"token_endpoint_auth_method":"private_key_jwt"}),
            serde_json::json!({"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{}]},"jwks_uri":"https://client.example/jwks"}),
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
        let mut client = metadata();
        client.token_endpoint_auth_method = "private_key_jwt".into();
        client.jwks_uri = Some("https://client.example/jwks".into());
        assert!(client.validate(&request).is_ok());
    }
}
