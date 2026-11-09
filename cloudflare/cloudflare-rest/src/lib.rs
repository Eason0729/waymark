//! Generated Cloudflare REST operations and the authenticated HTTP client.
mod client;

#[allow(clippy::all, clippy::pedantic, unused_imports)]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/cloudflare.rs"));
}

pub use client::client;
pub use generated::{Client, types};
