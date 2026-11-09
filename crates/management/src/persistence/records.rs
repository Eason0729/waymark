use waymark_protocol::Route;
#[derive(Clone, Debug)]
pub(crate) struct Installation {
    pub client_id: String,
    pub display_name: String,
    pub approved_at: Option<std::time::SystemTime>,
    pub revoked: bool,
}
#[derive(Clone)]
pub(crate) struct Registration {
    pub route: Route,
    pub tunnel_id: String,
}
pub(crate) struct ProviderWork {
    pub id: i64,
    pub hostname: String,
    pub tunnel_id: String,
    pub delete: bool,
}

#[derive(Clone, PartialEq)]
pub(crate) struct InstallationRequest {
    pub id: String,
    pub name: Option<String>,
    pub token_hash: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
    pub approve: Option<bool>,
    pub decided_at: Option<i64>,
    pub refresh_token_hash: Option<Vec<u8>>,
    pub confirmation: Option<Vec<u8>>,
}
