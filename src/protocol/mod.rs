//! Generated Waymark Interconnect messages, client, and server trait.
//! Core implements the generated trait in the management module, where Core is defined.
mod access_token;
pub mod cookies;
mod error;
pub mod installation;
mod service;
pub mod validation;
pub use access_token::InstallationAccessToken;
pub use error::{ErrorCode, OperationError};
pub use interconnect::interconnect_server::Interconnect;
pub use interconnect::*;
pub use service::*;
// Generated code is exempt from the readability lints.
#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
mod interconnect {
    tonic::include_proto!("waymark.interconnect.v1");
}
