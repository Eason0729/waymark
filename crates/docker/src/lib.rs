//! Docker observations for the shared Waymark proxy runtime.
//!
//! The source owns an `ApplicationSource` writer for its entire run. Docker reads
//! supply local configuration; the proxy owns registration and routing decisions.

mod backend;
mod instances;
mod labels;
mod observation;

use std::{path::PathBuf, time::Duration};
use tokio::sync::watch;

/// Local Docker access. Core and Edge share the Docker host's network namespace.
#[derive(Clone, Debug)]
pub struct DockerConfig {
    pub socket_path: PathBuf,
    /// Deadline for subscription setup and each complete list/inspect operation.
    pub request_timeout: Duration,
    /// Delay before rebuilding observation after a Docker failure.
    pub reconnect_delay: Duration,
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self {
            socket_path: "/var/run/docker.sock".into(),
            request_timeout: Duration::from_secs(30),
            reconnect_delay: Duration::from_secs(1),
        }
    }
}

/// Current configuration or observation problem. Labels and credentials are omitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub container_id: Option<String>,
    pub message: String,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid Docker configuration: {0}")]
    Configuration(&'static str),
    #[error("Docker request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("invalid Docker response: {0}")]
    Response(&'static str),
    #[error("invalid Docker event: {0}")]
    Event(#[from] serde_json::Error),
    #[error("application source rejected Docker inventory: {0}")]
    Source(#[from] waymark_protocol::OperationError),
}

/// Supervised Docker discovery. Construction does not start background work.
pub struct DockerSource {
    config: DockerConfig,
    client: reqwest::Client,
    diagnostics: watch::Sender<Vec<Diagnostic>>,
}

impl DockerSource {
    pub fn new(config: DockerConfig) -> Result<Self, Error> {
        if config.socket_path.as_os_str().is_empty()
            || config.request_timeout.is_zero()
            || config.reconnect_delay.is_zero()
        {
            return Err(Error::Configuration("empty socket path or zero duration"));
        }
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Configuration("cannot configure HTTP client"))?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .unix_socket(config.socket_path.clone())
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let (diagnostics, _) = watch::channel(Vec::new());
        Ok(Self {
            config,
            client,
            diagnostics,
        })
    }

    /// Latest complete set of diagnostics; slow readers do not block discovery.
    pub fn diagnostics(&self) -> watch::Receiver<Vec<Diagnostic>> {
        self.diagnostics.subscribe()
    }
}
