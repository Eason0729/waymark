//! gRPC over WebSocket transport for the protocol generated in `crate::protocol`: the client, and
//! the WebSocket framing Core's server shares. In-process callers use the same generated client
//! and server without opening a socket.
mod client;
pub mod core_authentication;
pub mod installation;
pub mod websocket;
pub(crate) use client::client;
#[cfg(test)]
pub(crate) use client::connect_socket;
pub use client::{Connection, Connector, RpcClient, connect_websocket, in_process};

/// Whether a URL host names this machine, where Core may be reached without TLS.
fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
}
