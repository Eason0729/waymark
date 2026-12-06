//! Docker observations for the shared Waymark proxy runtime.
//!
//! The source owns an `ApplicationSource` writer for its entire run. Docker reads
//! supply local configuration; the proxy owns routes and routing decisions.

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
    /// The cause chain names the socket problem, such as a missing file or refused permission.
    #[error("Docker request failed: {}", cause_chain(.0))]
    Request(#[from] reqwest::Error),
    #[error("invalid Docker response: {0}")]
    Response(&'static str),
    /// A timeout or an ended event stream.
    #[error("Docker observation failed: {0}")]
    Observation(&'static str),
    #[error("invalid Docker event: {0}")]
    Event(#[from] serde_json::Error),
    #[error("application source rejected Docker inventory: {0}")]
    Source(#[from] crate::protocol::OperationError),
}

fn cause_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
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
            rustls::crypto::aws_lc_rs::default_provider(),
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

    /// Latest complete set of diagnostics, replaced on every refresh or failure.
    pub fn diagnostics(&self) -> watch::Receiver<Vec<Diagnostic>> {
        self.diagnostics.subscribe()
    }

    /// Publish the current set, logging only the diagnostics that are new, so a persistent
    /// failure appears once in the log.
    fn report(&self, next: Vec<Diagnostic>) {
        let previous = self.diagnostics.send_replace(next.clone());
        for diagnostic in next.iter().filter(|d| !previous.contains(d)) {
            match &diagnostic.container_id {
                Some(container) => tracing::warn!(
                    container = %container,
                    message = %diagnostic.message,
                    "Docker container skipped"
                ),
                None => tracing::warn!(
                    socket = %self.config.socket_path.display(),
                    message = %diagnostic.message,
                    "Docker observation failed"
                ),
            }
        }
        if !previous.is_empty() && next.is_empty() {
            tracing::info!("Docker observation healthy");
        }
    }
}
