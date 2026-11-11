//! Private relational models. Application modules never receive ActiveModels or connections.

pub(super) mod client;
pub(super) mod local_access_token;
pub(super) mod metadata;
pub(super) mod provider_work;
pub(super) mod registration;
pub(super) mod registration_path;
pub(super) mod tunnel;
pub(super) mod user;

pub(super) mod accepted_totp_step;
pub(super) mod account_authentication;
pub(super) mod authentication_enrollment;
pub(super) mod browser_session;
pub(super) mod dashboard_mutation;
pub(super) mod login_challenge;
pub(super) mod recovery_code;

pub(super) mod installation_request;

pub(super) mod access_token;
pub(super) mod oauth_approval;
pub(super) mod oauth_authorization_code;
pub(super) mod oauth_consent;
pub(super) mod refresh_response;

pub(super) mod oauth_access_token;
pub(super) mod oauth_client_assertion;
