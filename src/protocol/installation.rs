//! The HTTP installation endpoints: paths and JSON bodies shared by Core and its clients.
//!
//! | Endpoint | Request | Response |
//! |---|---|---|
//! | `POST /interconnect/install` | empty body | `201 Created`, [`InstallResponse`] |
//! | `POST /interconnect/confirm` | [`ConfirmRequest`] | `202 Accepted` while approval is pending, then `200 OK`, [`ConfirmResponse`] |
//! | `POST /interconnect/refresh` | [`RefreshRequest`] | `200 OK`, [`RefreshResponse`] |
//!
//! Every body holds a credential, so each type zeroizes on drop and Debug omits its fields.
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const INSTALL_PATH: &str = "/interconnect/install";
pub const CONFIRM_PATH: &str = "/interconnect/confirm";
pub const REFRESH_PATH: &str = "/interconnect/refresh";

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct InstallResponse {
    pub id: String,
    pub installation_token: String,
    pub url: String,
    pub expires_at: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ConfirmRequest {
    pub installation_token: String,
}

/// Core also stores it sealed, for a retried confirmation.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ConfirmResponse {
    pub client_id: String,
    pub refresh_token: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RefreshRequest {
    pub refresh_token: String,
    pub request_id: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RefreshResponse {
    pub refresh_token: String,
    pub access_token: String,
    pub expires_at: String,
    pub installation_secret: String,
}

macro_rules! debug_without_fields {
    ($($name:ident),*) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )*};
}
debug_without_fields!(
    InstallResponse,
    ConfirmRequest,
    ConfirmResponse,
    RefreshRequest,
    RefreshResponse
);
