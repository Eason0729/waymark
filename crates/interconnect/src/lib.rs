//! gRPC over WebSocket transport for the protocol generated in `waymark_protocol`.
//! In-process callers use the same generated client and server without opening a socket.
mod client;
pub mod core_authentication;
mod http;
pub mod installation;
pub mod websocket;
pub use client::{
    InterconnectClient, connect_installation, connect_websocket, connect_websocket_lazy, in_process,
};
pub use http::router;
