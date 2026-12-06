use std::{path::Path, sync::Arc};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{Request, StatusCode},
    response::IntoResponse,
};
use cloudflare_api::Cloudflare;
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex, Semaphore},
    task::JoinHandle,
};
use waymark::management::{
    AssignedTunnel, CloudflareConfig, Core, CoreConfig, CoreOptions,
    authentication::{BootstrapAccount, EncryptionKey},
};

pub const TUNNEL: &str = "9c0a7922-53da-4a1f-9865-937a6bc93398";
const IDENTIFIER: &str = "0123456789abcdef0123456789abcdef";
const PROXY_SERVICE: &str = "http://localhost:3000";

pub fn tunnel() -> AssignedTunnel {
    AssignedTunnel {
        id: TUNNEL.into(),
        token: "connector-secret".into(),
    }
}

/// Core on `path`, or in memory, with `remote` as its Cloudflare.
pub fn options(path: Option<&Path>, remote: Option<&Remote>) -> CoreOptions {
    let config = CoreConfig {
        zone: "example.test".into(),
        hostname: "login.example.test".into(),
    };
    CoreOptions {
        database: path.map(Path::to_path_buf),
        cloudflare: remote.map(Remote::config),
        ..CoreOptions::new(config, EncryptionKey::new([11; 32]))
    }
}

pub async fn management(
    path: Option<&Path>,
    remote: Option<&Remote>,
) -> (Core, Option<BootstrapAccount>) {
    Core::start(options(path, remote)).await.unwrap()
}

pub fn scratch() -> tempfile::TempDir {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/cloudflare-tests");
    std::fs::create_dir_all(&path).unwrap();
    tempfile::tempdir_in(path).unwrap()
}

#[derive(Default)]
pub struct RemoteState {
    pub proxy_service: Option<String>,
    pub dns: Vec<Value>,
    pub tunnels: Vec<Value>,
    pub dns_creates: usize,
    pub dns_updates: usize,
    pub dns_deletes: usize,
    pub tunnel_creates: usize,
    /// Tunnel deletion requests, refused ones included.
    pub tunnel_deletes: usize,
    pub lose_dns_reply: bool,
    pub lose_tunnel_reply: bool,
    pub hold_tunnel_create: Option<Arc<Semaphore>>,
    /// Refuse tunnel deletion, as Cloudflare does while a connector is attached.
    pub connector_attached: bool,
    pub hold_dns_create: Option<Arc<Semaphore>>,
    /// Hostnames whose DNS record lookup always fails.
    pub unavailable_hostnames: Vec<String>,
}

pub struct Remote {
    pub state: Arc<Mutex<RemoteState>>,
    pub client: Cloudflare,
    task: JoinHandle<()>,
}
impl Drop for Remote {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Remote {
    pub fn config(&self) -> CloudflareConfig {
        CloudflareConfig {
            account_id: IDENTIFIER.into(),
            zone_id: IDENTIFIER.into(),
            proxy_service: PROXY_SERVICE.into(),
            client: self.client.clone(),
        }
    }

    pub async fn start() -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let state = Arc::new(Mutex::new(RemoteState::default()));
        let router = Router::new().fallback(handle).with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/client/v4", listener.local_addr().unwrap());
        let client = Cloudflare::with_client(
            url,
            reqwest::Client::builder()
                .retry(reqwest::retry::never())
                .build()
                .unwrap(),
        );
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            state,
            client,
            task,
        }
    }
}

pub fn dns(id: &str, name: &str, tunnel: &str) -> Value {
    let id = if id.len() == 32 {
        id.into()
    } else {
        uuid::Uuid::new_v4().simple().to_string()
    };
    json!({"id":id, "name":name, "type":"CNAME", "content":format!("{tunnel}.cfargotunnel.com"), "proxied":true, "ttl":1})
}
fn ok(result: Value) -> axum::response::Response {
    Json(json!({"success":true, "errors":[], "messages":[], "result":result, "result_info":{"page":1,"per_page":100}})).into_response()
}
fn lost() -> axum::response::Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"success":false,"errors":[],"messages":[]})),
    )
        .into_response()
}

async fn handle(
    State(state): State<Arc<Mutex<RemoteState>>>,
    request: Request<Body>,
) -> axum::response::Response {
    let method = request.method().to_string();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    let bytes = to_bytes(request.into_body(), 65536).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let mut remote = state.lock().await;
    if path.ends_with("/dns_records") {
        if method == "GET" {
            let hostname = query
                .split('&')
                .find_map(|part| part.strip_prefix("name.exact="))
                .unwrap();
            if remote.unavailable_hostnames.iter().any(|h| h == hostname) {
                return lost();
            }
            return ok(json!(
                remote
                    .dns
                    .iter()
                    .filter(|dns| dns["name"] == hostname)
                    .collect::<Vec<_>>()
            ));
        }
        assert_eq!(method, "POST");
        remote.dns_creates += 1;
        let mut record = dns("new", body["name"].as_str().unwrap(), TUNNEL);
        record["content"] = body["content"].clone();
        remote.dns.push(record.clone());
        let fail = std::mem::take(&mut remote.lose_dns_reply);
        let gate = remote.hold_dns_create.take();
        drop(remote);
        if let Some(gate) = gate {
            gate.acquire().await.unwrap().forget();
        }
        return if fail { lost() } else { ok(record) };
    }
    if let Some((_, id)) = path.split_once("/dns_records/") {
        let index = remote.dns.iter().position(|dns| dns["id"] == id).unwrap();
        if method == "DELETE" {
            remote.dns_deletes += 1;
            remote.dns.remove(index);
            return ok(json!({"id":id}));
        }
        assert_eq!(method, "PUT");
        remote.dns_updates += 1;
        let mut record = body;
        record["id"] = json!(id);
        remote.dns[index] = record.clone();
        return ok(record);
    }
    if path.ends_with("/cfd_tunnel") {
        if method == "GET" {
            return ok(json!(remote.tunnels));
        }
        assert_eq!(method, "POST");
        remote.tunnel_creates += 1;
        let record = json!({"id":uuid::Uuid::new_v4().to_string(), "name":body["name"]});
        remote.tunnels.push(record.clone());
        let lose = std::mem::take(&mut remote.lose_tunnel_reply);
        let gate = remote.hold_tunnel_create.take();
        drop(remote);
        if let Some(gate) = gate {
            gate.acquire().await.unwrap().forget();
        }
        return if lose { lost() } else { ok(record) };
    }
    if path.ends_with("/configurations") {
        assert_eq!(method, "PUT");
        assert_eq!(
            body["config"]["ingress"],
            json!([{"service":remote.proxy_service.clone().unwrap_or_else(|| PROXY_SERVICE.into())}])
        );
        return ok(json!({"version":1}));
    }
    if path.ends_with("/token") {
        return ok(json!("connector-secret"));
    }
    if let Some((_, id)) = path.split_once("/cfd_tunnel/") {
        assert_eq!(method, "DELETE");
        remote.tunnel_deletes += 1;
        if remote.connector_attached {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"success":false,"errors":[{"code":1022,"message":"Cannot delete tunnel with active connections"}],"messages":[]})),
            )
                .into_response();
        }
        let index = remote.tunnels.iter().position(|t| t["id"] == id).unwrap();
        let record = remote.tunnels.remove(index);
        return ok(record);
    }
    panic!("unexpected provider request {method} {path}")
}
