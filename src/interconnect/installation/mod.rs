//! Installation HTTP exchanges and crash recovery shared by Edge and Devkit.
//! The state file holds an [`InstallationRecord`] with credentials.
//! Its separate lock stays held across atomic replacements.
mod command;
mod storage;
use crate::protocol::InstallationAccessToken;
pub use command::install;
use rustls_platform_verifier::BuilderVerifierExt;
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use subtle::ConstantTimeEq;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;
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
#[derive(Clone, Serialize, Deserialize)]
struct PendingApproval {
    installation_token: String,
    url: String,
    expires_at: String,
}
#[derive(Clone, Serialize, Deserialize)]
struct Access {
    access_token: String,
    expires_at: String,
}
/// The installation file: Core's origin and the client's progress, persisted between runs.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(try_from = "RecordFile", into = "RecordFile")]
struct InstallationRecord {
    core: String,
    state: State,
}
#[derive(Clone, Default)]
enum State {
    #[default]
    Fresh,
    Pending(PendingApproval),
    Installed(Credentials),
}
#[derive(Clone)]
struct Credentials {
    client_id: String,
    refresh_token: String,
    /// The refresh in progress; a restart retries it with the same ID.
    request_id: Option<String>,
    access: Option<Access>,
    /// Pinned by the first refresh; records saved before Core issued one lack it.
    installation_secret: Option<String>,
}
/// The JSON layout of the installation file.
#[derive(Default, Serialize, Deserialize)]
struct RecordFile {
    core: String,
    pending: Option<PendingApproval>,
    client_id: Option<String>,
    refresh_token: Option<String>,
    request_id: Option<String>,
    access: Option<Access>,
    installation_secret: Option<String>,
}
impl TryFrom<RecordFile> for InstallationRecord {
    type Error = &'static str;
    fn try_from(file: RecordFile) -> Result<Self, Self::Error> {
        let state = match file {
            RecordFile {
                pending: None,
                client_id: None,
                refresh_token: None,
                request_id: None,
                access: None,
                installation_secret: None,
                ..
            } => State::Fresh,
            RecordFile {
                pending: Some(pending),
                client_id: None,
                refresh_token: None,
                request_id: None,
                access: None,
                installation_secret: None,
                ..
            } => State::Pending(pending),
            RecordFile {
                pending: None,
                client_id: Some(client_id),
                refresh_token: Some(refresh_token),
                request_id,
                access,
                installation_secret,
                ..
            } => State::Installed(Credentials {
                client_id,
                refresh_token,
                request_id,
                access,
                installation_secret,
            }),
            _ => return Err("inconsistent installation state"),
        };
        Ok(Self {
            core: file.core,
            state,
        })
    }
}
impl From<InstallationRecord> for RecordFile {
    fn from(record: InstallationRecord) -> Self {
        let mut file = RecordFile {
            core: record.core,
            ..RecordFile::default()
        };
        match record.state {
            State::Fresh => (),
            State::Pending(pending) => file.pending = Some(pending),
            State::Installed(credentials) => {
                file.client_id = Some(credentials.client_id);
                file.refresh_token = Some(credentials.refresh_token);
                file.request_id = credentials.request_id;
                file.access = credentials.access;
                file.installation_secret = credentials.installation_secret;
            }
        }
        file
    }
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
        match record.state {
            State::Installed(credentials) if !credentials.client_id.is_empty() => {
                Ok((core, credentials.client_id))
            }
            _ => Err(Error::InvalidState),
        }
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
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(transport_error)?
        .with_platform_verifier()
        .map_err(transport_error)?
        .with_no_client_auth();
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(transport_error)?;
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

    /// Save the installation token before returning the URL for display.
    pub async fn approval_url(&mut self) -> Result<Option<String>, Error> {
        match &self.record.state {
            State::Installed(_) => return Ok(None),
            State::Pending(pending)
                if parse_expires(&pending.expires_at, Error::InvalidState)?
                    > OffsetDateTime::now_utc() =>
            {
                return Ok(Some(pending.url.clone()));
            }
            State::Pending(_) | State::Fresh => (),
        }
        let response = self
            .http
            .post(self.endpoint("/interconnect/install"))
            .send()
            .await
            .map_err(transport_error)?;
        if response.status() != reqwest::StatusCode::CREATED {
            return Err(Error::Rejected(response.status().as_u16()));
        }
        let created: Created = decode(response).await?;
        let url = Url::parse(&created.url).map_err(|_| Error::InvalidResponse)?;
        if url.origin() != self.core.origin()
            || created.installation_token.is_empty()
            || parse_expires(&created.expires_at, Error::InvalidResponse)?
                <= OffsetDateTime::now_utc()
        {
            return Err(Error::InvalidResponse);
        }
        let approval_url = created.url.clone();
        self.record.state = State::Pending(PendingApproval {
            installation_token: created.installation_token,
            url: created.url,
            expires_at: created.expires_at,
        });
        self.save()?;
        Ok(Some(approval_url))
    }
    /// A pending response leaves the saved installation token available for the next poll.
    pub async fn confirm(&mut self) -> Result<bool, Error> {
        let pending = match &self.record.state {
            State::Installed(_) => return Ok(true),
            State::Pending(pending) => pending,
            State::Fresh => return Err(Error::InvalidState),
        };
        let response = self
            .http
            .post(self.endpoint("/interconnect/confirm"))
            .json(&serde_json::json!({ "installation_token": pending.installation_token }))
            .send()
            .await
            .map_err(transport_error)?;
        if response.status() == reqwest::StatusCode::ACCEPTED {
            return Ok(false);
        }
        if response.status() != reqwest::StatusCode::OK {
            let status = response.status().as_u16();
            if matches!(status, 403 | 404 | 410) {
                self.record.state = State::Fresh;
                self.save()?;
            }
            return Err(Error::Rejected(status));
        }
        let value: Confirmation = decode(response).await?;
        if value.client_id.is_empty() || value.refresh_token.is_empty() {
            return Err(Error::InvalidResponse);
        }
        self.record.state = State::Installed(Credentials {
            client_id: value.client_id,
            refresh_token: value.refresh_token,
            request_id: None,
            access: None,
            installation_secret: None,
        });
        self.save()?;
        Ok(true)
    }
    /// Persist the old token and request ID before rotating. Restart retries that exact operation.
    /// A record without an installation secret refreshes to obtain one.
    pub async fn access_token(&mut self) -> Result<InstallationAccessToken, Error> {
        self.get_access_token(false).await
    }

    pub(super) async fn get_access_token(
        &mut self,
        force: bool,
    ) -> Result<InstallationAccessToken, Error> {
        let credentials = self.credentials_mut()?;
        if credentials.request_id.is_none() {
            if !force
                && let Some(access) = &credentials.access
                && credentials.installation_secret.is_some()
                && parse_expires(&access.expires_at, Error::InvalidState)?
                    > OffsetDateTime::now_utc() + time::Duration::minutes(5)
            {
                return self.current_access_token();
            }
            credentials.request_id = Some(uuid::Uuid::new_v4().to_string());
        }
        let body = serde_json::json!({
            "refresh_token": credentials.refresh_token,
            "request_id": credentials.request_id
        });
        self.save()?;
        let response = self
            .http
            .post(self.endpoint("/interconnect/refresh"))
            .json(&body)
            .send()
            .await
            .map_err(transport_error)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(Error::Rejected(response.status().as_u16()));
        }
        let value: Rotation = decode(response).await?;
        if value.refresh_token.is_empty()
            || value.access_token.is_empty()
            || value.installation_secret.is_empty()
            || parse_expires(&value.expires_at, Error::InvalidResponse)?
                <= OffsetDateTime::now_utc()
        {
            return Err(Error::InvalidResponse);
        }
        let credentials = self.credentials_mut()?;
        if let Some(pinned) = &credentials.installation_secret
            && !bool::from(
                pinned
                    .as_bytes()
                    .ct_eq(value.installation_secret.as_bytes()),
            )
        {
            return Err(Error::CoreAuthenticationFailed);
        }
        credentials.installation_secret = Some(value.installation_secret);
        credentials.refresh_token = value.refresh_token;
        credentials.access = Some(Access {
            access_token: value.access_token,
            expires_at: value.expires_at,
        });
        credentials.request_id = None;
        self.save()?;
        self.current_access_token()
    }
    /// The secret Core proves it holds on each connection; present once [`Self::access_token`]
    /// succeeds.
    pub fn installation_secret(&self) -> Option<&str> {
        match &self.record.state {
            State::Installed(credentials) => credentials.installation_secret.as_deref(),
            State::Fresh | State::Pending(_) => None,
        }
    }
    fn credentials_mut(&mut self) -> Result<&mut Credentials, Error> {
        match &mut self.record.state {
            State::Installed(credentials) => Ok(credentials),
            State::Fresh | State::Pending(_) => Err(Error::InvalidState),
        }
    }
    fn current_access_token(&self) -> Result<InstallationAccessToken, Error> {
        let State::Installed(credentials) = &self.record.state else {
            return Err(Error::InvalidState);
        };
        let access = credentials.access.as_ref().ok_or(Error::InvalidState)?;
        Ok(InstallationAccessToken {
            installation_id: credentials.client_id.clone(),
            access_token: access.access_token.clone(),
            expires_at: Some(parse_expires(&access.expires_at, Error::InvalidState)?.into()),
        })
    }
}
fn validate_core(core: &str) -> Result<Url, Error> {
    let core = Url::parse(core).map_err(|_| Error::InvalidCore)?;
    let loopback = core
        .host_str()
        .is_some_and(crate::interconnect::is_loopback);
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

fn parse_expires(value: &str, error: Error) -> Result<OffsetDateTime, Error> {
    OffsetDateTime::parse(value, &Rfc3339).map_err(|_| error)
}
async fn decode<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T, Error> {
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
        if bytes.len() + chunk.len() > 16 * 1024 {
            return Err(Error::InvalidResponse);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)
}

/// A transport failure with its full cause chain.
fn transport_error(error: impl std::error::Error) -> Error {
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

    #[test]
    fn core_url_and_state_identity_are_checked_before_network_requests() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/client-installation/unit");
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

    #[test]
    fn records_keep_the_file_layout_and_reject_inconsistent_states() {
        use serde_json::{Value, json};
        let access = json!({"access_token":"access","expires_at":"2030-01-01T00:00:00Z"});
        let pending = json!({"installation_token":"token","url":"https://example.com/approve?id=1","expires_at":"2030-01-01T00:00:00Z"});
        let file = |fields: Value| {
            let mut file = json!({"core":"https://example.com/","pending":null,"client_id":null,"refresh_token":null,"request_id":null,"access":null,"installation_secret":null});
            for (key, value) in fields.as_object().unwrap() {
                file[key] = value.clone();
            }
            file
        };
        for saved in [
            file(json!({})),
            file(json!({"pending": pending})),
            file(json!({"client_id":"id","refresh_token":"refresh","request_id":"retry"})),
            file(
                json!({"client_id":"id","refresh_token":"refresh","access":access,"installation_secret":"secret"}),
            ),
        ] {
            let record: InstallationRecord = serde_json::from_value(saved.clone()).unwrap();
            assert_eq!(serde_json::to_value(record).unwrap(), saved);
        }
        // Saved before Core issued installation secrets.
        let mut legacy = file(json!({"client_id":"id","refresh_token":"refresh","access":access}));
        legacy
            .as_object_mut()
            .unwrap()
            .remove("installation_secret");
        let record: InstallationRecord = serde_json::from_value(legacy).unwrap();
        assert!(matches!(
            record.state,
            State::Installed(Credentials {
                installation_secret: None,
                ..
            })
        ));
        for inconsistent in [
            json!({"client_id":"id"}),
            json!({"refresh_token":"refresh"}),
            json!({"request_id":"retry"}),
            json!({"access":access}),
            json!({"pending":pending,"client_id":"id","refresh_token":"refresh"}),
        ] {
            assert!(serde_json::from_value::<InstallationRecord>(file(inconsistent)).is_err());
        }
    }
}
