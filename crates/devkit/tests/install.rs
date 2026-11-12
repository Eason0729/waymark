#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
use axum::{
    body::{Body, to_bytes},
    extract::Request,
    middleware::{self, Next},
    response::Response,
};
use std::{net::SocketAddr, process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, BufReader};
use waymark_management::{
    Core, CoreConfig,
    authentication::{AuthenticationPolicy, EncryptionKey},
};

#[tokio::test]
async fn installs_through_core_and_resumes_without_a_second_approval() {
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
    let session = core
        .sign_in("admin", &account.password, None)
        .await
        .unwrap()
        .dashboard_token
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let address = origin.clone();
    let router = waymark_management::http::router(core.clone()).layer(middleware::from_fn(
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
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/client-installation/commands");
    std::fs::create_dir_all(&root).unwrap();
    let dir = tempfile::tempdir_in(root).unwrap();
    for (name, executable) in [("devkit", env!("CARGO_BIN_EXE_devkit"))] {
        // The development feature replaces the data directory defaults.
        let kinds: &[&str] = if cfg!(feature = "development") {
            &["argument"]
        } else {
            &["argument", "xdg", "home", "relative-xdg"]
        };
        for &kind in kinds {
            let base = dir.path().join(kind);
            let home = base.join("home");
            let xdg = base.join("data");
            let path = match kind {
                "argument" => base.join("explicit").join(format!("{name}.json")),
                "xdg" => xdg.join("waymark").join(format!("{name}.json")),
                _ => home
                    .join(".local/share/waymark")
                    .join(format!("{name}.json")),
            };
            let command = || {
                let mut command = tokio::process::Command::new(executable);
                command
                    .args(["install", "--core", &origin])
                    .env("HOME", &home)
                    .env_remove("XDG_DATA_HOME");
                match kind {
                    "argument" => {
                        command.arg("--state-dir").arg(path.parent().unwrap());
                    }
                    "xdg" => {
                        command.env("XDG_DATA_HOME", &xdg);
                    }
                    "relative-xdg" => {
                        command.env("XDG_DATA_HOME", "relative-data");
                    }
                    _ => (),
                }
                command
            };
            let mut child = command()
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
            core.decide_installation(&session, id, true, Some(name))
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
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(saved["client_id"], id);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
                {
                    assert_eq!(
                        std::fs::metadata(path.parent().unwrap())
                            .unwrap()
                            .permissions()
                            .mode()
                            & 0o777,
                        0o700
                    );
                }
            }

            let output = command().output().await.unwrap();
            assert!(output.status.success());
            assert!(!String::from_utf8_lossy(&output.stdout).contains("Approve this installation"));
            assert!(
                !String::from_utf8_lossy(&output.stdout)
                    .contains(saved["refresh_token"].as_str().unwrap())
            );
        }
    }
    server.abort();
    let _ = server.await;
    core.shutdown().await.unwrap();
}
