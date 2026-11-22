//! A loopback Core that approves the `install` command of Edge and Devkit.
use axum::{
    body::{Body, to_bytes},
    extract::Request,
    middleware::{self, Next},
    response::Response,
};
use std::{net::SocketAddr, path::Path, process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, BufReader};
use waymark::management::{
    Core, CoreConfig,
    authentication::{AuthenticationPolicy, BrowserLogin, EncryptionKey},
};
use zeroize::Zeroizing;

pub struct ApprovingCore {
    core: Core,
    session: Zeroizing<String>,
    /// The `--core` origin; approval URLs point here instead of the HTTPS hostname.
    pub origin: String,
    server: tokio::task::JoinHandle<()>,
}

impl ApprovingCore {
    pub async fn start() -> Self {
        let core = Core::in_memory(CoreConfig {
            zone: "example.test".into(),
            hostname: "login.example.test".into(),
        })
        .await
        .unwrap();
        let account = core
            .initialize_authentication(
                EncryptionKey::new([13; 32]),
                AuthenticationPolicy::default(),
            )
            .await
            .unwrap()
            .unwrap();
        let BrowserLogin::Session {
            dashboard_token: session,
            ..
        } = core
            .sign_in("admin", &account.password, None)
            .await
            .unwrap()
        else {
            panic!("admin sign-in requires a second factor");
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let address = origin.clone();
        let router = waymark::management::http::router(core.clone()).layer(middleware::from_fn(
            move |mut request: Request, next: Next| {
                let address = address.clone();
                async move {
                    let install = request.uri().path() == "/interconnect/install";
                    request
                        .headers_mut()
                        .insert(http::header::HOST, "login.example.test".parse().unwrap());
                    let response = next.run(request).await;
                    if !install {
                        return response;
                    }
                    let (mut parts, body) = response.into_parts();
                    let mut value: serde_json::Value =
                        serde_json::from_slice(&to_bytes(body, 16384).await.unwrap()).unwrap();
                    value["url"] = value["url"]
                        .as_str()
                        .unwrap()
                        .replace("https://login.example.test", &address)
                        .into();
                    parts.headers.remove(http::header::CONTENT_LENGTH);
                    Response::from_parts(parts, Body::from(serde_json::to_vec(&value).unwrap()))
                }
            },
        ));
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Self {
            core,
            session,
            origin,
            server,
        }
    }

    /// Approve the installation `install` prints as `name`, check the private state file at
    /// `path`, then check that a second run resumes without approval.
    pub async fn install_and_resume(
        &self,
        name: &str,
        install: impl Fn() -> tokio::process::Command,
        path: &Path,
    ) {
        let mut child = install()
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();
        let line = tokio::time::timeout(Duration::from_secs(10), stdout.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let url = line.strip_prefix("Approve this installation: ").unwrap();
        let id = url.split("id=").nth(1).unwrap();
        self.core
            .decide_installation(&self.session, id, true, Some(name))
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(saved["client_id"], id);
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);

        let output = install().output().await.unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("Approve this installation"));
        assert!(!stdout.contains(saved["refresh_token"].as_str().unwrap()));
    }

    pub async fn shutdown(self) {
        self.server.abort();
        let _ = self.server.await;
        self.core.shutdown().await.unwrap();
    }
}

/// A fresh directory for installation state files.
pub fn directory() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/client-installation/commands");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::tempdir_in(root).unwrap()
}
