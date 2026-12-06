//! Installation HTTP exchanges and crash recovery shared by Edge and Devkit.
//! The state file holds an [`InstallationRecord`] with credentials.
//! Its separate lock stays held across atomic replacements.
mod command;
mod storage;
use crate::protocol::InstallationAccessToken;
use crate::protocol::installation::{
    CONFIRM_PATH, ConfirmRequest, ConfirmResponse, INSTALL_PATH, InstallResponse, REFRESH_PATH,
    RefreshRequest, RefreshResponse,
};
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
            rustls::crypto::aws_lc_rs::default_provider(),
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
            State::Pending(pending) if pending.is_valid(OffsetDateTime::now_utc())? => {
                return Ok(Some(pending.url.clone()));
            }
            State::Pending(_) | State::Fresh => (),
        }
        let response = self
            .http
            .post(self.endpoint(INSTALL_PATH))
            .send()
            .await
            .map_err(transport_error)?;
        if response.status() != reqwest::StatusCode::CREATED {
            return Err(Error::Rejected(response.status().as_u16()));
        }
        let created: InstallResponse = decode(response).await?;
        let pending =
            PendingApproval::from_response(&created, &self.core, OffsetDateTime::now_utc())?;
        let url = pending.url.clone();
        self.record.state = State::Pending(pending);
        self.save()?;
        Ok(Some(url))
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
            .post(self.endpoint(CONFIRM_PATH))
            .json(&ConfirmRequest {
                installation_token: pending.installation_token.clone(),
            })
            .send()
            .await
            .map_err(transport_error)?;
        if response.status() == reqwest::StatusCode::ACCEPTED {
            return Ok(false);
        }
        if response.status() != reqwest::StatusCode::OK {
            let status = response.status().as_u16();
            if restarts_installation(status) {
                self.record.state = State::Fresh;
                self.save()?;
            }
            return Err(Error::Rejected(status));
        }
        let confirmed: ConfirmResponse = decode(response).await?;
        self.record.state = State::Installed(Credentials::confirmed(&confirmed)?);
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
        if !credentials.needs_refresh(OffsetDateTime::now_utc(), force)? {
            return credentials.access_token();
        }
        let body = credentials.refresh_request();
        self.save()?;
        let response = self
            .http
            .post(self.endpoint(REFRESH_PATH))
            .json(&body)
            .send()
            .await
            .map_err(transport_error)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(Error::Rejected(response.status().as_u16()));
        }
        let rotated: RefreshResponse = decode(response).await?;
        let credentials = self.credentials_mut()?;
        credentials.apply_rotation(&rotated, OffsetDateTime::now_utc())?;
        let access_token = credentials.access_token();
        self.save()?;
        access_token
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
}

/// Core denied the installation, or its installation token is unknown or expired: the next
/// approval starts over.
fn restarts_installation(status: u16) -> bool {
    matches!(status, 403 | 404 | 410)
}
impl PendingApproval {
    /// Validate Core's install response: an unexpired token approved on Core's own origin.
    fn from_response(
        created: &InstallResponse,
        core: &Url,
        now: OffsetDateTime,
    ) -> Result<Self, Error> {
        let url = Url::parse(&created.url).map_err(|_| Error::InvalidResponse)?;
        if url.origin() != core.origin()
            || created.installation_token.is_empty()
            || parse_expires(&created.expires_at, Error::InvalidResponse)? <= now
        {
            return Err(Error::InvalidResponse);
        }
        Ok(Self {
            installation_token: created.installation_token.clone(),
            url: created.url.clone(),
            expires_at: created.expires_at.clone(),
        })
    }
    fn is_valid(&self, now: OffsetDateTime) -> Result<bool, Error> {
        Ok(parse_expires(&self.expires_at, Error::InvalidState)? > now)
    }
}
impl Credentials {
    fn confirmed(confirmed: &ConfirmResponse) -> Result<Self, Error> {
        if confirmed.client_id.is_empty() || confirmed.refresh_token.is_empty() {
            return Err(Error::InvalidResponse);
        }
        Ok(Self {
            client_id: confirmed.client_id.clone(),
            refresh_token: confirmed.refresh_token.clone(),
            request_id: None,
            access: None,
            installation_secret: None,
        })
    }
    /// Refresh when asked to, when a refresh is unfinished, without a pinned installation
    /// secret, or within 5 minutes of the access token's expiry.
    fn needs_refresh(&self, now: OffsetDateTime, force: bool) -> Result<bool, Error> {
        let Some(access) = &self.access else {
            return Ok(true);
        };
        Ok(force
            || self.request_id.is_some()
            || self.installation_secret.is_none()
            || parse_expires(&access.expires_at, Error::InvalidState)?
                <= now + time::Duration::minutes(5))
    }
    /// The refresh to send, reusing the request ID of an unfinished refresh.
    fn refresh_request(&mut self) -> RefreshRequest {
        RefreshRequest {
            refresh_token: self.refresh_token.clone(),
            request_id: self
                .request_id
                .get_or_insert_with(|| uuid::Uuid::new_v4().to_string())
                .clone(),
        }
    }
    /// Store a refresh response. The first one pins the installation secret; a later one with a
    /// different secret comes from another Core and changes nothing.
    fn apply_rotation(
        &mut self,
        rotated: &RefreshResponse,
        now: OffsetDateTime,
    ) -> Result<(), Error> {
        if rotated.refresh_token.is_empty()
            || rotated.access_token.is_empty()
            || rotated.installation_secret.is_empty()
            || parse_expires(&rotated.expires_at, Error::InvalidResponse)? <= now
        {
            return Err(Error::InvalidResponse);
        }
        if let Some(pinned) = &self.installation_secret
            && !bool::from(
                pinned
                    .as_bytes()
                    .ct_eq(rotated.installation_secret.as_bytes()),
            )
        {
            return Err(Error::CoreAuthenticationFailed);
        }
        self.installation_secret = Some(rotated.installation_secret.clone());
        self.refresh_token = rotated.refresh_token.clone();
        self.access = Some(Access {
            access_token: rotated.access_token.clone(),
            expires_at: rotated.expires_at.clone(),
        });
        self.request_id = None;
        Ok(())
    }
    fn access_token(&self) -> Result<InstallationAccessToken, Error> {
        let access = self.access.as_ref().ok_or(Error::InvalidState)?;
        Ok(InstallationAccessToken {
            installation_id: self.client_id.clone(),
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

    fn at(value: &str) -> OffsetDateTime {
        OffsetDateTime::parse(value, &Rfc3339).unwrap()
    }
    const NOW: &str = "2030-01-01T00:00:00Z";
    fn installed(expires_at: &str, installation_secret: Option<&str>) -> Credentials {
        Credentials {
            client_id: "id".into(),
            refresh_token: "refresh".into(),
            request_id: None,
            access: Some(Access {
                access_token: "access".into(),
                expires_at: expires_at.into(),
            }),
            installation_secret: installation_secret.map(Into::into),
        }
    }
    fn rotation(installation_secret: &str) -> RefreshResponse {
        RefreshResponse {
            refresh_token: "rotated".into(),
            access_token: "new access".into(),
            expires_at: "2030-01-08T00:00:00Z".into(),
            installation_secret: installation_secret.into(),
        }
    }

    #[test]
    fn access_tokens_refresh_five_minutes_before_expiry_or_without_a_pinned_secret() {
        let now = at(NOW);
        let fresh = installed("2030-01-01T00:05:01Z", Some("secret"));
        assert!(!fresh.needs_refresh(now, false).unwrap());
        assert!(fresh.needs_refresh(now, true).unwrap());
        let expiring = installed("2030-01-01T00:05:00Z", Some("secret"));
        assert!(expiring.needs_refresh(now, false).unwrap());
        let unpinned = installed("2030-01-02T00:00:00Z", None);
        assert!(unpinned.needs_refresh(now, false).unwrap());
        let mut unfinished = fresh.clone();
        let first = unfinished.refresh_request();
        assert!(unfinished.needs_refresh(now, false).unwrap());
        // A restart retries the unfinished refresh with the same ID.
        assert_eq!(unfinished.refresh_request().request_id, first.request_id);
        let mut confirmed = fresh;
        confirmed.access = None;
        assert!(confirmed.needs_refresh(now, false).unwrap());
    }

    #[test]
    fn the_first_refresh_pins_the_installation_secret_and_a_different_one_is_refused() {
        let now = at(NOW);
        let mut credentials = installed(NOW, None);
        credentials.refresh_request();
        credentials
            .apply_rotation(&rotation("secret"), now)
            .unwrap();
        assert_eq!(credentials.installation_secret.as_deref(), Some("secret"));
        assert_eq!(credentials.refresh_token, "rotated");
        assert!(credentials.request_id.is_none());
        assert_eq!(
            credentials.access_token().unwrap().access_token,
            "new access"
        );

        let mut pinned = installed(NOW, Some("secret"));
        pinned.refresh_request();
        assert!(matches!(
            pinned.apply_rotation(&rotation("another Core's secret"), now),
            Err(Error::CoreAuthenticationFailed)
        ));
        assert_eq!(pinned.installation_secret.as_deref(), Some("secret"));
        assert_eq!(pinned.refresh_token, "refresh");
        assert!(pinned.request_id.is_some());
        pinned.apply_rotation(&rotation("secret"), now).unwrap();
        assert_eq!(pinned.refresh_token, "rotated");
    }

    #[test]
    fn malformed_core_responses_are_refused() {
        let now = at(NOW);
        let changed = |change: fn(&mut RefreshResponse)| {
            let mut response = rotation("secret");
            change(&mut response);
            response
        };
        for malformed in [
            changed(|r| r.refresh_token.clear()),
            changed(|r| r.access_token.clear()),
            changed(|r| r.installation_secret.clear()),
            changed(|r| r.expires_at = NOW.into()),
            changed(|r| r.expires_at = "tomorrow".into()),
        ] {
            let mut credentials = installed(NOW, None);
            assert!(matches!(
                credentials.apply_rotation(&malformed, now),
                Err(Error::InvalidResponse)
            ));
            assert!(credentials.installation_secret.is_none());
        }
        for (client_id, refresh_token) in [("", "refresh"), ("id", "")] {
            let confirmed = ConfirmResponse {
                client_id: client_id.into(),
                refresh_token: refresh_token.into(),
            };
            assert!(Credentials::confirmed(&confirmed).is_err());
        }
        let core = Url::parse("https://core.example.com").unwrap();
        let created = |url: &str, installation_token: &str, expires_at: &str| InstallResponse {
            id: "1".into(),
            installation_token: installation_token.into(),
            url: url.into(),
            expires_at: expires_at.into(),
        };
        let approve = "https://core.example.com/approve?id=1";
        let later = "2030-01-01T00:10:00Z";
        let pending = PendingApproval::from_response(&created(approve, "token", later), &core, now);
        assert!(pending.unwrap().is_valid(now).unwrap());
        assert!(
            !PendingApproval::from_response(&created(approve, "token", later), &core, now)
                .unwrap()
                .is_valid(at(later))
                .unwrap()
        );
        for refused in [
            created("https://elsewhere.example.com/approve?id=1", "token", later),
            created(approve, "", later),
            created(approve, "token", NOW),
        ] {
            assert!(PendingApproval::from_response(&refused, &core, now).is_err());
        }
    }

    #[test]
    fn a_denied_unknown_or_expired_installation_starts_over() {
        for status in [403, 404, 410] {
            assert!(restarts_installation(status));
        }
        for status in [400, 401, 429, 500, 503] {
            assert!(!restarts_installation(status));
        }
    }
}
