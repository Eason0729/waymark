#![allow(dead_code)]

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
    routing::get,
};
use http::{Request, StatusCode};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, UnixListener},
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use waymark::docker::{Diagnostic, DockerConfig, DockerSource};
use waymark::management::{AssignedTunnel, CoreOptions, authentication::EncryptionKey};
use waymark::management::{Core, CoreConfig};
use waymark::proxy::ProxyRunner;

type Gate = (oneshot::Sender<()>, oneshot::Receiver<()>);

#[derive(Default)]
pub struct Engine {
    minimum_api: Option<&'static str>,
    pub containers: Mutex<BTreeMap<String, Value>>,
    pub unavailable: AtomicBool,
    pub fail_list: AtomicBool,
    pub subscriptions: AtomicUsize,
    pub lists: AtomicUsize,
    pub gate: Mutex<Option<Gate>>,
    streams: Mutex<Vec<mpsc::Sender<Result<Bytes, Infallible>>>>,
    pub requests: Mutex<Vec<String>>,
    pub since: Mutex<Option<String>>,
}

impl Engine {
    pub fn with_minimum_api(version: &'static str) -> Self {
        Self {
            minimum_api: Some(version),
            ..Self::default()
        }
    }

    pub fn put(&self, container: Value) {
        self.containers
            .lock()
            .unwrap()
            .insert(container["Id"].as_str().unwrap().into(), container);
    }
    pub async fn event(&self, id: &str, action: &str, time: i64) {
        self.raw_event(format!(
            "{}\n",
            json!({"Type":"container", "Action":action, "Actor":{"ID":id}, "timeNano":time})
        ))
        .await;
    }
    pub async fn raw_event(&self, value: String) {
        let senders = self.streams.lock().unwrap().clone();
        for sender in senders {
            let _ = sender.send(Ok(Bytes::from(value.clone()))).await;
        }
    }
    pub fn disconnect(&self) {
        self.streams.lock().unwrap().clear();
    }
    pub fn pause_inspect(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered, waiting) = oneshot::channel();
        let (release, released) = oneshot::channel();
        *self.gate.lock().unwrap() = Some((entered, released));
        (waiting, release)
    }
    pub fn router(self: &Arc<Self>) -> Router {
        let api_version = self.minimum_api.unwrap_or("1.47");
        Router::new()
            .route("/version", get(version))
            .route(
                &format!("/v{api_version}/info"),
                get(|| async { Json(json!({"SystemTime":"2026-11-03T00:00:00Z"})) }),
            )
            .route(&format!("/v{api_version}/events"), get(events))
            .route(&format!("/v{api_version}/containers/json"), get(list))
            .route(
                &format!("/v{api_version}/containers/{{id}}/json"),
                get(inspect),
            )
            .with_state(self.clone())
    }
}

async fn version(State(engine): State<Arc<Engine>>) -> Response {
    if engine.unavailable.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    Json(json!({"ApiVersion":"1.56", "MinAPIVersion":engine.minimum_api.unwrap_or("1.40")}))
        .into_response()
}
async fn events(
    State(engine): State<Arc<Engine>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    *engine.since.lock().unwrap() = query.get("since").cloned();
    let (sender, receiver) = mpsc::channel(512);
    engine.streams.lock().unwrap().push(sender);
    engine.subscriptions.fetch_add(1, Ordering::SeqCst);
    engine.requests.lock().unwrap().push("subscribe".into());
    Response::new(Body::from_stream(ReceiverStream::new(receiver)))
}
async fn list(State(engine): State<Arc<Engine>>) -> Response {
    engine.lists.fetch_add(1, Ordering::SeqCst);
    engine.requests.lock().unwrap().push("list".into());
    if engine.fail_list.load(Ordering::SeqCst) {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let rows: Vec<_> = engine
        .containers
        .lock()
        .unwrap()
        .values()
        .filter(|v| v["State"]["Running"] == true)
        .map(|v| json!({"Id":v["Id"]}))
        .collect();
    Json(rows).into_response()
}
async fn inspect(State(engine): State<Arc<Engine>>, Path(id): Path<String>) -> Response {
    let value = engine.containers.lock().unwrap().get(&id).cloned();
    let gate = engine.gate.lock().unwrap().take();
    if let Some((entered, release)) = gate {
        let _ = entered.send(());
        let _ = release.await;
    }
    match value {
        Some(value) => Json(value).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub fn container(id: &str, host: &str, port: u16) -> Value {
    json!({
        "Id":id, "State":{"Running":true,"StartedAt":"2026-11-03T00:00:00Z"},
        "Config":{"Labels":{"waymark.host":host,"waymark.port":port.to_string(),"waymark.auth":"public"}},
        "HostConfig":{"NetworkMode":"bridge"},
        "NetworkSettings":{"Networks":{"bridge":{"IPAddress":"127.0.0.1"}}}
    })
}

pub struct Fixture {
    pub engine: Arc<Engine>,
    pub diagnostics: watch::Receiver<Vec<Diagnostic>>,
    pub proxy: Router,
    pub stop: CancellationToken,
    pub discovery: JoinHandle<Result<(), waymark::docker::Error>>,
    pub port: u16,
    management: Core,
    client: JoinHandle<Result<(), waymark::protocol::OperationError>>,
    servers: Vec<JoinHandle<()>>,
    directory: tempfile::TempDir,
}

impl Fixture {
    pub async fn start(engine: Arc<Engine>) -> Self {
        Self::start_with(engine, DockerConfig::default()).await
    }
    pub async fn start_with(engine: Arc<Engine>, mut config: DockerConfig) -> Self {
        let scratch = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/scratch");
        std::fs::create_dir_all(&scratch).unwrap();
        let directory = tempfile::Builder::new()
            .prefix("docker-")
            .tempdir_in(scratch)
            .unwrap();
        config.socket_path = directory.path().join("engine.sock");
        config.reconnect_delay = Duration::from_millis(20);
        config.request_timeout = Duration::from_secs(2);
        let socket = UnixListener::bind(&config.socket_path).unwrap();
        let app_socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = app_socket.local_addr().unwrap().port();
        // Tests may prepare labels before the upstream port is known.
        for value in engine.containers.lock().unwrap().values_mut() {
            if value["Config"]["Labels"]["waymark.port"] == "1" {
                value["Config"]["Labels"]["waymark.port"] = json!(port.to_string());
            }
        }
        let (management, _) = Core::start(CoreOptions::new(
            CoreConfig {
                zone: "example.test".into(),
                hostname: "login.example.test".into(),
            },
            EncryptionKey::new([0; 32]),
        ))
        .await
        .unwrap();
        let access_token = management
            .bootstrap_local(
                "docker test",
                Some(AssignedTunnel {
                    id: "test-tunnel".into(),
                    token: "fixture".into(),
                }),
            )
            .await
            .unwrap();
        let (client, proxy, source) = ProxyRunner::new(
            management.in_process_client(access_token),
            management.rate_limiter(),
            waymark::proxy::ProxyConfig {
                management_hostname: "login.example.test".into(),
            },
        )
        .unwrap();
        let discovery = DockerSource::new(config).unwrap();
        let diagnostics = discovery.diagnostics();
        let stop = CancellationToken::new();
        let engine_router = engine.router();
        let stopped = stop.clone();
        let engine_server = tokio::spawn(async move {
            axum::serve(socket, engine_router)
                .with_graceful_shutdown(stopped.cancelled_owned())
                .await
                .unwrap();
        });
        let stopped = stop.clone();
        let upstream = Router::new()
            .route(
                "/stream",
                get(|| async {
                    use futures_util::StreamExt;
                    let body = futures_util::stream::once(async {
                        Ok::<_, Infallible>(Bytes::from_static(b"ready"))
                    })
                    .chain(futures_util::stream::pending());
                    Body::from_stream(body)
                }),
            )
            .fallback(|| async { "application response" });
        let app_server = tokio::spawn(async move {
            axum::serve(app_socket, upstream)
                .with_graceful_shutdown(stopped.cancelled_owned())
                .await
                .unwrap();
        });
        Self {
            engine,
            diagnostics,
            proxy: proxy.router(),
            port,
            discovery: tokio::spawn(discovery.run(source, stop.clone())),
            client: tokio::spawn(client.run(stop.clone())),
            stop,
            management,
            servers: vec![engine_server, app_server],
            directory,
        }
    }
    pub async fn snapshot(&mut self) -> Vec<Diagnostic> {
        tokio::time::timeout(Duration::from_secs(5), self.diagnostics.changed())
            .await
            .unwrap()
            .unwrap();
        self.diagnostics.borrow_and_update().clone()
    }
    pub async fn request(&self, host: &str) -> Response {
        self.request_path(host, "/").await
    }
    pub async fn request_path(&self, host: &str, path: &str) -> Response {
        self.proxy
            .clone()
            .oneshot(
                Request::builder()
                    .extension(axum::extract::ConnectInfo(
                        "127.0.0.1:12345".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .uri(path)
                    .header("host", host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }
    pub async fn status(&self, host: &str, expected: StatusCode) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if self.request(host).await.status() == expected {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    pub async fn shutdown(self) {
        self.stop.cancel();
        self.discovery.await.unwrap().unwrap();
        self.client.await.unwrap().unwrap();
        self.management.shutdown().await.unwrap();
        self.engine.disconnect();
        for server in self.servers {
            server.abort();
            let _ = server.await;
        }
    }
}
