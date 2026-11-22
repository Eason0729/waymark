//! OAuth requests, public-client metadata and opaque access-token responses.
mod client_metadata;
mod client_registration;
mod validation;
pub(crate) use validation::{callback, label};

use crate::management::authentication::User;
pub use client_metadata::fetch_client_metadata;
pub use client_registration::{register_client, registered_client_metadata};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Deserialize, Serialize)]
pub struct OAuthAuthorizationRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub resource: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub scope: Option<String>,
    pub state: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct OAuthClientMetadata {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    #[serde(default = "public_client")]
    pub token_endpoint_auth_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_types: Option<Vec<String>>,
    #[serde(flatten)]
    pub additional: std::collections::BTreeMap<String, serde_json::Value>,
}
fn public_client() -> String {
    "none".into()
}

/// Dynamic Client Registration request; unknown metadata is ignored.
#[derive(Deserialize)]
pub struct OAuthClientRegistration {
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub grant_types: Option<Vec<String>>,
    pub response_types: Option<Vec<String>>,
}

/// Browser binding is delivered only as a cookie by the HTTP adapter.
pub struct OAuthConsentRequest {
    pub id: String,
    pub binding_token: Zeroizing<String>,
    pub expires_at: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct OAuthConsentDetails {
    pub id: String,
    pub client_id: String,
    pub client_name: String,
    pub label: String,
    pub redirect_uri: String,
    pub scope: String,
    pub expires_at: String,
    pub approved: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_url: Option<String>,
}

#[derive(Serialize, Deserialize, utoipa::ToSchema)]
pub struct OAuthDecision {
    pub redirect_url: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct OAuthApproval {
    pub id: String,
    pub client_id: String,
    pub client_name: String,
    pub user: User,
    pub label: String,
    pub scope: String,
    pub created_at: String,
    pub revoked: bool,
    pub expires_at: Option<String>,
}

#[derive(Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct OAuthTokenRequest {
    pub grant_type: String,
    pub client_id: String,
    pub code: String,
    pub redirect_uri: String,
    pub resource: String,
    #[serde(default)]
    pub code_verifier: String,
}

#[derive(Serialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub scope: String,
}
