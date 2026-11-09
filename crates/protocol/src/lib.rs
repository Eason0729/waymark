//! Generated Waymark Interconnect messages, client, and server trait.
//! Core implements the generated trait in the management crate, where Core is defined.
mod credential;
mod error;
mod service;
pub mod validation;
pub use credential::InstallationCredential;
pub use error::{ErrorCode, OperationError};
pub use interconnect::interconnect_server::Interconnect;
pub use interconnect::*;
pub use service::*;
pub mod interconnect {
    tonic::include_proto!("waymark.interconnect.v1");
}
