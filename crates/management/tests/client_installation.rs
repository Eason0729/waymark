#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
use axum::{
    body::{Body, to_bytes},
    extract::Request,
    middleware::{self, Next},
    response::Response,
};
use http::header;
use serde_json::Value;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use waymark_interconnect::installation::{Error, Installation};
use waymark_management::{
    Core, CoreConfig,
    authentication::{AuthenticationPolicy, EncryptionKey},
};

#[tokio::test]
async fn installation_resumes_confirmation_and_refresh_after_lost_responses() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/client-installation/tests");
    std::fs::create_dir_all(&root).unwrap();
    let dir = tempfile::tempdir_in(root).unwrap();
    let path = dir.path().join("installation.json");
    let core = Core::in_memory(CoreConfig {
        zone: "example.test".into(),
        hostname: "login.example.test".into(),
    })
    .await
    .unwrap();
    let account = core
        .initialize_authentication(
            EncryptionKey::new([29; 32]),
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
    let lose_confirm = Arc::new(AtomicBool::new(true));
    let lose_refresh = Arc::new(AtomicBool::new(true));
    let router = waymark_management::http::router(core.clone()).layer(middleware::from_fn(
        move |mut request: Request, next: Next| {
            let address = address.clone();
            let lose_confirm = lose_confirm.clone();
            let lose_refresh = lose_refresh.clone();
            async move {
                let path = request.uri().path().to_owned();
                request
                    .headers_mut()
                    .insert(header::HOST, "login.example.test".parse().unwrap());
                let response = next.run(request).await;
                let (mut parts, body) = response.into_parts();
                // Map the HTTPS approval URL to this fixture's loopback transport only.
                if path == "/interconnect/install" {
                    let bytes = to_bytes(body, 16384).await.unwrap();
                    let mut value: Value = serde_json::from_slice(&bytes).unwrap();
                    value["url"] = value["url"]
                        .as_str()
                        .unwrap()
                        .replace("https://login.example.test", &address)
                        .into();
                    parts.headers.remove(header::CONTENT_LENGTH);
                    return Response::from_parts(
                        parts,
                        Body::from(serde_json::to_vec(&value).unwrap()),
                    );
                }
                if (path == "/interconnect/confirm"
                    && parts.status == http::StatusCode::OK
                    && lose_confirm.swap(false, Ordering::SeqCst))
                    || (path == "/interconnect/refresh"
                        && lose_refresh.swap(false, Ordering::SeqCst))
                {
                    return Response::from_parts(parts, Body::from("response lost"));
                }
                Response::from_parts(parts, body)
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
    let mut installation = Installation::open(&origin, &path).unwrap();
    let url = installation.approval_url().await.unwrap().unwrap();
    assert!(matches!(
        Installation::open(&origin, &path),
        Err(Error::InUse)
    ));
    drop(installation);
    let mut installation = Installation::open(&origin, &path).unwrap();
    assert_eq!(installation.approval_url().await.unwrap().unwrap(), url);
    assert!(!installation.confirm().await.unwrap());
    let id = reqwest::Url::parse(&url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == "id")
        .unwrap()
        .1
        .to_string();
    core.decide_installation(&session, &id, true, Some("Development laptop"), "approve")
        .await
        .unwrap();
    assert!(installation.confirm().await.is_err());
    drop(installation);
    let mut installation = Installation::open(&origin, &path).unwrap();
    assert!(installation.confirm().await.unwrap());
    assert!(installation.access_token().await.is_err());
    let pending: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(pending["request_id"].is_string());
    let old_refresh = pending["refresh_token"].as_str().unwrap();
    drop(installation);
    let mut installation = Installation::open(&origin, &path).unwrap();
    let access_token = installation.access_token().await.unwrap();
    assert_eq!(access_token.client_id, id);
    assert!(!format!("{access_token:?}").contains(&access_token.access_token));
    let saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(saved["request_id"].is_null());
    assert_ne!(saved["refresh_token"], old_refresh);
    assert_eq!(
        installation.access_token().await.unwrap().access_token,
        access_token.access_token
    );
    drop(installation);
    assert!(matches!(
        Installation::open("https://other.example.test", &path),
        Err(Error::InvalidState)
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    server.abort();
    let _ = server.await;
    core.shutdown().await.unwrap();
}
