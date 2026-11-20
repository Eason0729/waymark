//! Installation HTTP exchanges and crash recovery shared by Edge and Devkit.
//! The state file holds an [`InstallationRecord`] with credentials.
//! Its separate lock stays held across atomic replacements.
mod client;
mod storage;
pub use client::{
    development_state_dir, exit, init_logging, install, run_until_shutdown, shutdown_signal,
    state_file,
};
use rustls_platform_verifier::BuilderVerifierExt;
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use subtle::ConstantTimeEq;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;
use waymark_protocol::InstallationAccessToken;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("installation state is already in use")]
    InUse,
    #[error("installation state could not be read or saved")]
    Storage(#[source] std::io::Error),
    #[error("installation state is invalid or belongs to another Core")]
    InvalidState,
    #[error("Core must be an HTTPS origin (HTTP is allowed on loopback)")]
    InvalidCore,
    #[error("Core returned an invalid installation response")]
    InvalidResponse,
    /// The cause chain explains DNS, TLS or timeout failures; it never contains credentials.
    #[error("could not contact Core ({0}); retry with the same state file")]
    Transport(String),
    #[error("Core rejected the installation request (HTTP {0})")]
    Rejected(u16),
    #[error("Core authentication failed: Core issued a different installation secret")]
    CoreAuthenticationFailed,
}
/// An installation token awaiting approval, with its approval URL.
#[derive(Serialize, Deserialize)]
struct PendingApproval {
    installation_token: String,
    url: String,
    expires_at: String,
}
#[derive(Serialize, Deserialize)]
struct Access {
    access_token: String,
    expires_at: String,
}
/// The installation file: Core's origin and the client's credentials, persisted between runs.
#[derive(Default, Serialize, Deserialize)]
struct InstallationRecord {
    core: String,
    pending: Option<PendingApproval>,
    client_id: Option<String>,
    refresh_token: Option<String>,
    request_id: Option<String>,
    access: Option<Access>,
    /// Pinned by the first refresh; records saved before Core issued one lack it.
    installation_secret: Option<String>,
}
#[derive(Deserialize)]
struct Created {
    installation_token: String,
    url: String,
    expires_at: String,
}
#[derive(Deserialize)]
struct Confirmation {
    client_id: String,
    refresh_token: String,
}
#[derive(Deserialize)]
struct Rotation {
    refresh_token: String,
    access_token: String,
    expires_at: String,
    installation_secret: String,
}

pub struct Installation {
    core: Url,
    http: reqwest::Client,
    store: storage::Store,
    record: InstallationRecord,
}
impl Installation {
    /// Read the installation address and ID without taking credential ownership.
    /// Atomic record replacement permits concurrent readers while the daemon rotates tokens.
    pub fn identity(path: impl AsRef<Path>) -> Result<(Url, String), Error> {
        let record = storage::load(path.as_ref())?.ok_or(Error::InvalidState)?;
        let core = validate_core(&record.core)?;
        let client_id = record
            .client_id
            .filter(|id| !id.is_empty())
            .ok_or(Error::InvalidState)?;
        if record.refresh_token.is_none() {
            return Err(Error::InvalidState);
        }
        Ok((core, client_id))
    }
    pub fn open(core: &str, path: impl AsRef<Path>) -> Result<Self, Error> {
        let core = validate_core(core)?;
        let store = storage::Store::open(path.as_ref())?;
        let record = store.load()?.unwrap_or_default();
        Self::from_record(core, store, record)
    }

    /// Load Core's address and credentials from an existing installation.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, Error> {
        let store = storage::Store::open(path.as_ref())?;
        let record = store.load()?.ok_or(Error::InvalidState)?;
        let core = validate_core(&record.core)?;
        Self::from_record(core, store, record)
    }

    pub fn core_url(&self) -> &Url {
        &self.core
    }

    fn from_record(
        core: Url,
        store: storage::Store,
        mut record: InstallationRecord,
    ) -> Result<Self, Error> {
        if !record.core.is_empty() && record.core != core.as_str() {
            return Err(Error::InvalidState);
        }
        record.core = core.to_string();
        if record.refresh_token.is_some() != record.client_id.is_some()
            || record.request_id.is_some() && record.refresh_token.is_none()
            || record.pending.is_some() && record.refresh_token.is_some()
        {
            return Err(Error::InvalidState);
        }
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(transport)?
        .with_platform_verifier()
        .map_err(transport)?
        .with_no_client_auth();
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(transport)?;
        Ok(Self {
            core,
            http,
            store,
            record,
        })
    }
    fn endpoint(&self, path: &str) -> Url {
        self.core.join(path).expect("fixed endpoint")
    }
    fn save(&self) -> Result<(), Error> {
        self.store.save(&self.record)
    }

    /// Save the confirmation secret before returning the URL for display.
    pub async fn approval_url(&mut self) -> Result<Option<String>, Error> {
        if self.record.refresh_token.is_some() {
            self.save()?;
            return Ok(None);
        }
        if let Some(pending) = &self.record.pending
            && expires(&pending.expires_at)? > OffsetDateTime::now_utc()
        {
            self.save()?;
            return Ok(Some(pending.url.clone()));
        }
        let response = self
            .http
            .post(self.endpoint("/interconnect/install"))
            .send()
            .await
            .map_err(transport)?;
        if response.status() != reqwest::StatusCode::CREATED {
            return Err(Error::Rejected(response.status().as_u16()));
        }
        let created: Created = decode(response).await?;
        let url = Url::parse(&created.url).map_err(|_| Error::InvalidResponse)?;
        if url.origin() != self.core.origin()
            || created.installation_token.is_empty()
            || expires(&created.expires_at)? <= OffsetDateTime::now_utc()
        {
            return Err(Error::InvalidResponse);
        }
        self.record.pending = Some(PendingApproval {
            installation_token: created.installation_token,
            url: created.url,
            expires_at: created.expires_at,
        });
        self.save()?;
        Ok(self
            .record
            .pending
            .as_ref()
            .map(|pending| pending.url.clone()))
    }
    /// A pending response leaves the saved installation token available for the next poll.
    pub async fn confirm(&mut self) -> Result<bool, Error> {
        if self.record.refresh_token.is_some() {
            self.save()?;
            return Ok(true);
        }
        let pending = self.record.pending.as_ref().ok_or(Error::InvalidState)?;
        let response = self
            .http
            .post(self.endpoint("/interconnect/confirm"))
            .json(&serde_json::json!({ "installation_token": pending.installation_token }))
            .send()
            .await
            .map_err(transport)?;
        if response.status() == reqwest::StatusCode::ACCEPTED {
            return Ok(false);
        }
        if response.status() != reqwest::StatusCode::OK {
            return Err(Error::Rejected(response.status().as_u16()));
        }
        let value: Confirmation = decode(response).await?;
        if value.client_id.is_empty() || value.refresh_token.is_empty() {
            return Err(Error::InvalidResponse);
        }
        self.record.client_id = Some(value.client_id);
        self.record.refresh_token = Some(value.refresh_token);
        self.record.pending = None;
        self.save()?;
        Ok(true)
    }
    /// Persist the old token and request ID before rotating. Restart retries that exact operation.
    /// A record without an installation secret refreshes to obtain one.
    pub async fn access_token(&mut self) -> Result<InstallationAccessToken, Error> {
        if self.record.request_id.is_none() {
            if let Some(access) = &self.record.access
                && self.record.installation_secret.is_some()
                && expires(&access.expires_at)?
                    > OffsetDateTime::now_utc() + time::Duration::minutes(5)
            {
                self.save()?;
                return self.current_access_token();
            }
            if self.record.refresh_token.is_none() {
                return Err(Error::InvalidState);
            }
            self.record.request_id = Some(uuid::Uuid::new_v4().to_string());
        }
        self.save()?;
        let body = serde_json::json!({
            "refresh_token": self.record.refresh_token,
            "request_id": self.record.request_id
        });
        let response = self
            .http
            .post(self.endpoint("/interconnect/refresh"))
            .json(&body)
            .send()
            .await
            .map_err(transport)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(Error::Rejected(response.status().as_u16()));
        }
        let value: Rotation = decode(response).await?;
        if value.refresh_token.is_empty()
            || value.access_token.is_empty()
            || value.installation_secret.is_empty()
            || expires(&value.expires_at)? <= OffsetDateTime::now_utc()
        {
            return Err(Error::InvalidResponse);
        }
        if let Some(pinned) = &self.record.installation_secret
            && !bool::from(
                pinned
                    .as_bytes()
                    .ct_eq(value.installation_secret.as_bytes()),
            )
        {
            return Err(Error::CoreAuthenticationFailed);
        }
        self.record.installation_secret = Some(value.installation_secret);
        self.record.refresh_token = Some(value.refresh_token);
        self.record.access = Some(Access {
            access_token: value.access_token,
            expires_at: value.expires_at,
        });
        self.record.request_id = None;
        self.save()?;
        self.current_access_token()
    }
    /// The secret Core proves it holds on each connection; present once [`Self::access_token`]
    /// succeeds.
    pub fn installation_secret(&self) -> Option<&str> {
        self.record.installation_secret.as_deref()
    }
    fn current_access_token(&self) -> Result<InstallationAccessToken, Error> {
        let access = self.record.access.as_ref().ok_or(Error::InvalidState)?;
        Ok(InstallationAccessToken {
            client_id: self.record.client_id.clone().ok_or(Error::InvalidState)?,
            access_token: access.access_token.clone(),
            expires_at: Some(expires(&access.expires_at)?.into()),
        })
    }
}
fn validate_core(core: &str) -> Result<Url, Error> {
    let core = Url::parse(core).map_err(|_| Error::InvalidCore)?;
    let loopback = matches!(core.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if !(core.scheme() == "https" || core.scheme() == "http" && loopback)
        || !core.username().is_empty()
        || core.password().is_some()
        || core.path() != "/"
        || core.query().is_some()
        || core.fragment().is_some()
    {
        return Err(Error::InvalidCore);
    }
    Ok(core)
}

fn expires(value: &str) -> Result<OffsetDateTime, Error> {
    OffsetDateTime::parse(value, &Rfc3339).map_err(|_| Error::InvalidResponse)
}
async fn decode<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T, Error> {
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(transport)? {
        if bytes.len() + chunk.len() > 16 * 1024 {
            return Err(Error::InvalidResponse);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)
}

/// A transport failure with its full cause chain.
fn transport(error: impl std::error::Error) -> Error {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    Error::Transport(message)
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn hangup_requests_shutdown() {
        use futures_util::FutureExt;
        let signal = shutdown_signal();
        tokio::pin!(signal);
        // The first poll installs the handlers, so SIGHUP no longer ends the test process.
        assert!((&mut signal).now_or_never().is_none());
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::HUP)
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), signal)
            .await
            .expect("SIGHUP requests shutdown")
            .unwrap();
    }

    #[test]
    fn core_url_and_state_identity_are_checked_before_network_requests() {
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/client-installation/unit");
        std::fs::create_dir_all(&root).unwrap();
        let dir = tempfile::tempdir_in(root).unwrap();
        for url in [
            "http://example.com",
            "https://name:secret@example.com",
            "https://example.com/path",
            "https://example.com/?secret=value",
            "https://example.com/#fragment",
        ] {
            assert!(matches!(
                Installation::open(url, dir.path().join("state.json")),
                Err(Error::InvalidCore)
            ));
        }
        let path = dir.path().join("state.json");
        std::fs::write(&path, b"damaged state").unwrap();
        assert!(matches!(
            Installation::open("https://example.com", &path),
            Err(Error::InvalidState)
        ));
    }
}
