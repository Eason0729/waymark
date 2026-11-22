use crate::docker::{Diagnostic, DockerSource, Error, instances::Instances};
use crate::proxy::ApplicationSource;
use bytes::BytesMut;
use futures_util::StreamExt;
use serde::Deserialize;
use std::collections::BTreeMap;
use tokio::sync::mpsc;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

// Only the inspected fields used by discovery cross this private boundary.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Container {
    pub id: String,
    pub state: State,
    pub config: Config,
    pub host_config: HostConfig,
    pub network_settings: NetworkSettings,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct State {
    pub running: bool,
    pub started_at: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Config {
    #[serde(default, deserialize_with = "null_as_default")]
    pub labels: BTreeMap<String, String>,
}
fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct HostConfig {
    pub network_mode: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct NetworkSettings {
    #[serde(default, deserialize_with = "null_as_default")]
    pub networks: BTreeMap<String, Endpoint>,
}
#[derive(Deserialize)]
pub(crate) struct Endpoint {
    #[serde(rename = "IPAddress", default)]
    pub ip_address: String,
    #[serde(rename = "GlobalIPv6Address", default)]
    pub global_ipv6_address: String,
}
#[derive(Deserialize)]
pub(crate) struct Event {
    #[serde(rename = "Type")]
    pub kind: String,
    #[serde(rename = "Action")]
    pub action: String,
    #[serde(rename = "Actor")]
    pub actor: Option<Actor>,
    #[serde(rename = "timeNano")]
    pub time_nano: i64,
}
#[derive(Deserialize)]
pub(crate) struct Actor {
    #[serde(rename = "ID")]
    pub id: String,
}
#[derive(Deserialize)]
struct Summary {
    #[serde(rename = "Id")]
    id: String,
}
#[derive(Deserialize)]
struct Version {
    #[serde(rename = "ApiVersion")]
    api_version: String,
    #[serde(rename = "MinAPIVersion", default)]
    min_api_version: String,
}

#[derive(Deserialize)]
struct Info {
    #[serde(rename = "SystemTime")]
    system_time: String,
}

impl DockerSource {
    /// Run until cancelled. Docker failures invalidate observation immediately,
    /// then retry from a new subscription and full list. Dropping this future
    /// drops its writer and event reader, invalidating routing and owned work.
    pub async fn run(
        self,
        mut source: ApplicationSource,
        shutdown: CancellationToken,
    ) -> Result<(), Error> {
        source.invalidate();
        loop {
            let result = tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                result = self.observe(&mut source) => result,
            };
            source.invalidate();
            if shutdown.is_cancelled() {
                return Ok(());
            }
            match result {
                Err(error @ Error::Source(_)) => return Err(error),
                Err(error) => {
                    self.report(vec![Diagnostic {
                        container_id: None,
                        message: error.to_string(),
                    }]);
                }
                Ok(()) => return Ok(()),
            }
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                _ = tokio::time::sleep(self.config.reconnect_delay) => {},
            }
        }
    }

    async fn observe(&self, source: &mut ApplicationSource) -> Result<(), Error> {
        let version: Version = tokio::time::timeout(self.config.request_timeout, async {
            Ok::<Version, Error>(self.get("/version").await?.json().await?)
        })
        .await
        .map_err(|_| Error::Observation("Docker version read timed out"))??;
        let maximum = api_version(&version.api_version)?;
        let minimum = if version.min_api_version.is_empty() {
            (1, 24)
        } else {
            api_version(&version.min_api_version)?
        };
        // Prefer the API revision this client was written against. A newer daemon
        // can require a higher 1.x revision for the same endpoints.
        let selected = maximum.min(minimum.max((1, 47)));
        if selected < minimum || selected < (1, 40) || selected.0 != 1 {
            return Err(Error::Response(
                "no compatible Docker API version (requires API 1.40 or newer in the 1.x series)",
            ));
        }
        let prefix = format!("/v{}.{}", selected.0, selected.1);
        let info: Info = tokio::time::timeout(self.config.request_timeout, async {
            Ok::<Info, Error>(self.get(&format!("{prefix}/info")).await?.json().await?)
        })
        .await
        .map_err(|_| Error::Observation("Docker clock read timed out"))??;
        let checkpoint = time::OffsetDateTime::parse(
            &info.system_time,
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|_| Error::Response("invalid Docker system time"))?;
        let since = format!(
            "{}.{:09}",
            checkpoint.unix_timestamp(),
            checkpoint.nanosecond()
        );
        // Docker flushes headers just before registering its event subscriber.
        // Request replay from its own clock to cover that setup gap without
        // depending on clock synchronization between the process and daemon.
        let response = self.get(&format!("{prefix}/events?since={since}")).await?;
        let (sender, mut events) = mpsc::channel(256);
        let mut reader = AbortOnDropHandle::new(tokio::spawn(read_events(response, sender)));
        let mut instances = Instances::default();
        let mut published = false;
        let mut deadline = tokio::time::Instant::now() + self.config.request_timeout;
        loop {
            // Repeatedly superseded snapshots share one deadline. A busy or
            // untrustworthy observation cannot keep old routes alive forever.
            let snapshot = tokio::time::timeout_at(deadline, self.snapshot(&prefix));
            tokio::pin!(snapshot);
            let mut changed = false;
            // A failed/overflowed event reader wins over a simultaneous snapshot.
            let containers = loop {
                tokio::select! {
                    biased;
                    result = &mut reader => return reader_result(result),
                    event = events.recv() => {
                        let event = event.ok_or(Error::Observation("Docker events ended"))?;
                        if instances.retire(&event) && published {
                            source.replace_instances(instances.applications())?;
                        }
                        changed = true;
                    }
                    result = &mut snapshot => break result.map_err(|_| Error::Observation("Docker inventory timed out"))??,
                }
            };
            if reader.is_finished() {
                return reader_result(reader.await);
            }
            if changed {
                // Never publish a snapshot superseded while it was being read.
                continue;
            }
            let diagnostics = instances.refresh(containers)?;
            source.replace_instances(instances.applications())?;
            published = true;
            self.report(diagnostics);
            let event = tokio::select! {
                biased;
                result = &mut reader => return reader_result(result),
                event = events.recv() => event.ok_or(Error::Observation("Docker events ended"))?,
            };
            if instances.retire(&event) {
                source.replace_instances(instances.applications())?;
            }
            deadline = tokio::time::Instant::now() + self.config.request_timeout;
        }
    }

    async fn get(&self, path: &str) -> Result<reqwest::Response, Error> {
        tokio::time::timeout(
            self.config.request_timeout,
            self.client.get(format!("http://localhost{path}")).send(),
        )
        .await
        .map_err(|_| Error::Observation("Docker request timed out"))??
        .error_for_status()
        .map_err(Error::from)
    }

    async fn snapshot(&self, prefix: &str) -> Result<Vec<Container>, Error> {
        let summaries: Vec<Summary> = self
            .get(&format!("{prefix}/containers/json"))
            .await?
            .json()
            .await?;
        let mut containers = Vec::new();
        for summary in summaries {
            if summary.id.is_empty() || !summary.id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::Response("invalid Docker container ID"));
            }
            let response = match self
                .get(&format!("{prefix}/containers/{}/json", summary.id))
                .await
            {
                Err(Error::Request(e)) if e.status() == Some(reqwest::StatusCode::NOT_FOUND) => {
                    continue;
                }
                other => other?,
            };
            let container: Container = response.json().await?;
            if container.id != summary.id {
                return Err(Error::Response("container inspect ID mismatch"));
            }
            containers.push(container);
        }
        Ok(containers)
    }
}

fn api_version(value: &str) -> Result<(u16, u16), Error> {
    let (major, minor) = value
        .split_once('.')
        .ok_or(Error::Response("invalid Docker API version"))?;
    Ok((
        major
            .parse()
            .map_err(|_| Error::Response("invalid Docker API version"))?,
        minor
            .parse()
            .map_err(|_| Error::Response("invalid Docker API version"))?,
    ))
}

fn reader_result(result: Result<Result<(), Error>, tokio::task::JoinError>) -> Result<(), Error> {
    match result {
        Ok(Err(error)) => Err(error),
        _ => Err(Error::Observation("Docker event reader stopped")),
    }
}

/// Exec and healthcheck events never change a container's routes. A healthcheck emits
/// several per probe, and each kept event discards the snapshot being read.
fn affects_inventory(action: &str) -> bool {
    !action.starts_with("exec_") && !action.starts_with("health_status")
}

async fn read_events(
    response: reqwest::Response,
    sender: mpsc::Sender<Event>,
) -> Result<(), Error> {
    let mut stream = response.bytes_stream();
    let mut buffer = BytesMut::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        buffer.extend_from_slice(&chunk);
        while let Some(end) = buffer.iter().position(|b| *b == b'\n') {
            if end > 1024 * 1024 {
                return Err(Error::Response("Docker event exceeds size limit"));
            }
            let line = buffer.split_to(end + 1);
            if line[..end].iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let event: Event = serde_json::from_slice(&line[..end])?;
            if (event.kind != "container" && event.kind != "network")
                || !affects_inventory(&event.action)
            {
                continue;
            }
            if event.action.is_empty()
                || event.time_nano <= 0
                || event.actor.as_ref().is_none_or(|actor| actor.id.is_empty())
            {
                return Err(Error::Response("incomplete Docker lifecycle event"));
            }
            sender
                .try_send(event)
                .map_err(|_| Error::Observation("Docker event queue overflowed or closed"))?;
        }
        if buffer.len() > 1024 * 1024 {
            return Err(Error::Response("Docker event exceeds size limit"));
        }
    }
    Err(Error::Observation("Docker event stream disconnected"))
}
