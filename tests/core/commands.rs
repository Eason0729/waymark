use std::{path::Path, process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, BufReader};

fn directory() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/core-start/commands");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::tempdir_in(root.canonicalize().unwrap()).unwrap()
}

#[tokio::test]
async fn key_generation_and_environment_help_do_not_start_core_or_disclose_configured_secrets() {
    let mut keys = Vec::new();
    for _ in 0..2 {
        let result = tokio::process::Command::new(env!("CARGO_BIN_EXE_core"))
            .arg("keygen")
            .output()
            .await
            .unwrap();
        assert!(result.status.success());
        let key = String::from_utf8(result.stdout).unwrap();
        assert_eq!(
            data_encoding::BASE64
                .decode(key.trim().as_bytes())
                .unwrap()
                .len(),
            32
        );
        keys.push(key);
    }
    assert_ne!(keys[0], keys[1]);
    let result = tokio::process::Command::new(env!("CARGO_BIN_EXE_core"))
        .args(["start", "--help"])
        .env("WAYMARK_CLOUDFLARE_API_TOKEN", "private-api-marker")
        .env("WAYMARK_ENCRYPTION_KEY", "private-key-marker")
        .output()
        .await
        .unwrap();
    assert!(result.status.success());
    let help = String::from_utf8(result.stdout).unwrap();
    assert!(help.contains("WAYMARK_ENCRYPTION_KEY"));
    assert!(help.contains("WAYMARK_CLOUDFLARE_API_TOKEN"));
    assert!(!help.contains("private-api-marker"));
    assert!(!help.contains("private-key-marker"));
}

#[tokio::test]
async fn environment_only_start_uses_unix_and_sigterm_releases_state() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let directory = directory();
    let state = directory.path().join("state");
    let dashboard = directory.path().join("dashboard");
    std::fs::create_dir(&dashboard).unwrap();
    std::fs::write(dashboard.join("index.html"), "<html>dashboard</html>").unwrap();
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = proxy.local_addr().unwrap();
    // Deny CONNECT locally so this command test never reaches Cloudflare or changes DNS.
    let server = tokio::spawn(async move {
        axum::serve(
            proxy,
            axum::Router::new().fallback(|| async { http::StatusCode::BAD_GATEWAY }),
        )
        .await
        .unwrap();
    });
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_core"))
        .arg("start")
        .env("WAYMARK_ZONE", "example.test")
        .env(
            "WAYMARK_CLOUDFLARE_ACCOUNT_ID",
            "0123456789abcdef0123456789abcdef",
        )
        .env(
            "WAYMARK_CLOUDFLARE_ZONE_ID",
            "0123456789abcdef0123456789abcdef",
        )
        .env("WAYMARK_CLOUDFLARE_API_TOKEN", "private-api-marker")
        .env(
            "WAYMARK_ENCRYPTION_KEY",
            data_encoding::BASE64.encode(&[42; 32]),
        )
        .env("WAYMARK_STATE_DIR", &state)
        .env("WAYMARK_DASHBOARD_DIR", &dashboard)
        .env(
            "WAYMARK_DOCKER_SOCKET",
            directory.path().join("missing.sock"),
        )
        .env("HTTPS_PROXY", format!("http://{address}"))
        .env("https_proxy", format!("http://{address}"))
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .env_remove("WAYMARK_HOSTNAME")
        .env_remove("WAYMARK_SOCKET")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let account = tokio::time::timeout(Duration::from_secs(10), output.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(account, "Initial administrator: admin");
    let password = output.next_line().await.unwrap().unwrap();
    assert!(password.starts_with("Initial password: "));
    let socket = state.join("core.sock");
    let http = reqwest::Client::builder()
        .unix_socket(socket.clone())
        .no_proxy()
        .build()
        .unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(10),
        http.get("http://localhost/web/me")
            .header("host", "dashboard.example.test")
            .header("cf-connecting-ip", "192.0.2.1")
            .send(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status(), 401);
    assert!(response.text().await.unwrap().contains("session_invalid"));
    let pid = child.id().unwrap();
    #[cfg(target_os = "linux")]
    {
        let inodes: std::collections::BTreeSet<_> = std::fs::read_dir(format!("/proc/{pid}/fd"))
            .unwrap()
            .flatten()
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .filter_map(|link| {
                link.to_str()
                    .and_then(|s| s.strip_prefix("socket:["))
                    .and_then(|s| s.strip_suffix(']'))
                    .map(str::to_owned)
            })
            .collect();
        for table in ["tcp", "tcp6"] {
            for line in std::fs::read_to_string(format!("/proc/{pid}/net/{table}"))
                .unwrap()
                .lines()
                .skip(1)
            {
                let fields: Vec<_> = line.split_whitespace().collect();
                assert!(
                    !(fields[3] == "0A" && inodes.contains(fields[9])),
                    "Core opened a TCP listener"
                );
            }
        }
    }
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(pid as i32).unwrap(),
        rustix::process::Signal::TERM,
    )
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
    assert!(!String::from_utf8_lossy(&result.stderr).contains("private-api-marker"));
    assert!(!socket.exists());
    std::fs::File::open(state.join("core.lock"))
        .unwrap()
        .try_lock()
        .unwrap();
    server.abort();
    let _ = server.await;
}
