use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    routing::get,
};
use http::{Request, StatusCode};
use tower::ServiceExt;
use waymark::management::{CoreOptions, authentication::EncryptionKey};

#[tokio::test]
async fn a_static_build_registers_each_file_with_its_mime_and_head_response() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/dashboard/routing");
    std::fs::create_dir_all(&root).unwrap();
    let directory = tempfile::tempdir_in(root).unwrap();
    std::fs::create_dir(directory.path().join("nested")).unwrap();
    std::fs::write(
        directory.path().join("index.html"),
        "<html>dashboard</html>",
    )
    .unwrap();
    std::fs::write(
        directory.path().join("nested/application.js"),
        "export const value = 1;",
    )
    .unwrap();
    let (core, _) = waymark::management::Core::start(CoreOptions::new(
        waymark::management::CoreConfig {
            zone: "example.test".into(),
            hostname: "login.example.test".into(),
        },
        EncryptionKey::new([0; 32]),
    ))
    .await
    .unwrap();
    let api = Router::new().route("/web/me", get(|| async { StatusCode::UNAUTHORIZED }));
    let router =
        waymark::management::http::frontend_from_directory(core.clone(), api, directory.path())
            .unwrap();
    for (method, path, status, content_type, body) in [
        (
            "GET",
            "/nested/application.js",
            StatusCode::OK,
            Some("text/javascript"),
            "export const value = 1;",
        ),
        (
            "HEAD",
            "/nested/application.js",
            StatusCode::OK,
            Some("text/javascript"),
            "",
        ),
        (
            "GET",
            "/approve?id=123",
            StatusCode::OK,
            Some("text/html; charset=utf-8"),
            "<html>dashboard</html>",
        ),
        (
            "GET",
            "/unknown.js",
            StatusCode::OK,
            Some("text/html; charset=utf-8"),
            "<html>dashboard</html>",
        ),
        ("GET", "/web/me", StatusCode::UNAUTHORIZED, None, ""),
        ("GET", "/web/missing", StatusCode::NOT_FOUND, None, ""),
        (
            "POST",
            "/nested/application.js",
            StatusCode::METHOD_NOT_ALLOWED,
            None,
            "",
        ),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .extension(ConnectInfo(
                        "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{method} {path}");
        if let Some(content_type) = content_type {
            assert_eq!(response.headers()[http::header::CONTENT_TYPE], content_type);
        }
        if method == "HEAD" {
            assert_eq!(response.headers()[http::header::CONTENT_LENGTH], "23");
        }
        assert_eq!(to_bytes(response.into_body(), 1024).await.unwrap(), body);
    }
    core.shutdown().await.unwrap();
}
#[tokio::test]
async fn precompressed_files_are_served_when_the_client_accepts_their_encoding() {
    let (core, _) = waymark::management::Core::start(CoreOptions::new(
        waymark::management::CoreConfig {
            zone: "example.test".into(),
            hostname: "login.example.test".into(),
        },
        EncryptionKey::new([0; 32]),
    ))
    .await
    .unwrap();
    let router =
        waymark::management::http::frontend(core.clone(), Router::new(), |path| match path {
            "app.js" => Some("javascript".into()),
            "app.js.br" => Some("brotli".into()),
            "app.js.gz" => Some("gzip".into()),
            "index.html" => Some("<html>app</html>".into()),
            "index.html.br" => Some("brotli page".into()),
            "plain.txt" => Some("plain".into()),
            _ => None,
        });
    for (path, accept, encoding, vary, body) in [
        ("/app.js", None, None, true, "javascript"),
        (
            "/app.js",
            Some("gzip, deflate, br, zstd"),
            Some("br"),
            true,
            "brotli",
        ),
        ("/app.js", Some("br;q=0, gzip"), Some("gzip"), true, "gzip"),
        ("/app.js", Some("BR; q=0.5"), Some("br"), true, "brotli"),
        ("/app.js", Some("identity"), None, true, "javascript"),
        ("/any/page", Some("br"), Some("br"), true, "brotli page"),
        ("/any/page", Some("gzip"), None, true, "<html>app</html>"),
        ("/plain.txt", Some("br, gzip"), None, false, "plain"),
    ] {
        let mut request = Request::builder()
            .extension(ConnectInfo(
                "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
            ))
            .uri(path);
        if let Some(accept) = accept {
            request = request.header(http::header::ACCEPT_ENCODING, accept);
        }
        let response = router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let headers = response.headers();
        assert_eq!(response.status(), StatusCode::OK, "{path} {accept:?}");
        assert_eq!(
            headers
                .get(http::header::CONTENT_ENCODING)
                .map(|value| value.to_str().unwrap()),
            encoding,
            "{path} {accept:?}"
        );
        assert_eq!(
            headers.contains_key(http::header::VARY),
            vary,
            "{path} {accept:?}"
        );
        assert_eq!(
            headers[http::header::CONTENT_LENGTH],
            body.len().to_string()
        );
        if path == "/app.js" {
            assert_eq!(headers[http::header::CONTENT_TYPE], "text/javascript");
        }
        assert_eq!(to_bytes(response.into_body(), 1024).await.unwrap(), body);
    }
    core.shutdown().await.unwrap();
}
#[tokio::test]
async fn assets_use_regular_routes_and_api_errors_do_not_fall_back_to_index() {
    let api = Router::new()
        .route("/web/me", get(|| async { StatusCode::UNAUTHORIZED }))
        .route("/interconnect", get(|| async { StatusCode::BAD_REQUEST }));
    let (core, _) = waymark::management::Core::start(CoreOptions::new(
        waymark::management::CoreConfig {
            zone: "example.test".into(),
            hostname: "login.example.test".into(),
        },
        EncryptionKey::new([0; 32]),
    ))
    .await
    .unwrap();
    let router = waymark::management::http::frontend(core.clone(), api, |path| match path {
        "build-a92.js" => Some("javascript".into()),
        "index.html" => Some("<html>app</html>".into()),
        _ => None,
    });
    for (method, path, status, body) in [
        ("GET", "/build-a92.js", StatusCode::OK, "javascript"),
        ("GET", "/any/page", StatusCode::OK, "<html>app</html>"),
        ("HEAD", "/any/page", StatusCode::OK, ""),
        ("POST", "/any/page", StatusCode::NOT_FOUND, ""),
        ("GET", "/web/me", StatusCode::UNAUTHORIZED, ""),
        ("POST", "/web/me", StatusCode::METHOD_NOT_ALLOWED, ""),
        ("GET", "/web/unknown", StatusCode::NOT_FOUND, ""),
        ("GET", "/oauth/missing", StatusCode::NOT_FOUND, ""),
        ("GET", "/interconnect", StatusCode::BAD_REQUEST, ""),
        ("GET", "/interconnect/unknown", StatusCode::NOT_FOUND, ""),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .extension(ConnectInfo(
                        "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{method} {path}");
        if status == StatusCode::OK {
            assert_eq!(
                response.headers()[http::header::X_FRAME_OPTIONS],
                "DENY",
                "{method} {path}"
            );
        }
        assert_eq!(to_bytes(response.into_body(), 1024).await.unwrap(), body);
    }
}
#[tokio::test]
async fn the_sso_limiter_protects_sign_in() {
    use waymark::rate_limit::{Budget, SsoLimiter};
    let minute = |amount| Budget {
        amount,
        window: std::time::Duration::from_secs(60),
        burst: amount,
    };
    let (core, _) = waymark::management::Core::start(CoreOptions {
        sso_limiter: SsoLimiter::new(minute(40), minute(1)),
        ..CoreOptions::new(
            waymark::management::CoreConfig {
                zone: "example.test".into(),
                hostname: "login.example.test".into(),
            },
            EncryptionKey::new([0; 32]),
        )
    })
    .await
    .unwrap();
    let router = waymark::management::http::router(core.clone());
    for expected in [StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/web/session")
                    .header("host", "login.example.test")
                    .header("origin", "https://login.example.test")
                    .header("x-waymark-csrf", "1")
                    .header("content-type", "application/json")
                    .extension(ConnectInfo(
                        "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                    ))
                    .body(Body::from(r#"{"name":"unknown","password":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        if expected == StatusCode::TOO_MANY_REQUESTS {
            assert!(response.headers().contains_key("retry-after"));
        }
    }
    core.shutdown().await.unwrap();
}
#[tokio::test]
async fn the_sign_in_budget_limits_installation_and_oauth_requests() {
    use waymark::rate_limit::{Budget, SsoLimiter};
    let minute = |amount| Budget {
        amount,
        window: std::time::Duration::from_secs(60),
        burst: amount,
    };
    let (core, _) = waymark::management::Core::start(CoreOptions {
        sso_limiter: SsoLimiter::new(minute(40), minute(1)),
        ..CoreOptions::new(
            waymark::management::CoreConfig {
                zone: "example.test".into(),
                hostname: "login.example.test".into(),
            },
            EncryptionKey::new([0; 32]),
        )
    })
    .await
    .unwrap();
    let router = waymark::management::http::router(core.clone());
    // Each path uses its own address, so only its own requests spend that address's budget.
    for (method, path, peer) in [
        ("POST", "/interconnect/install", "192.0.2.1:1234"),
        ("GET", "/oauth/authorize", "192.0.2.2:1234"),
        ("POST", "/oauth/token", "192.0.2.3:1234"),
    ] {
        let mut statuses = Vec::new();
        for _ in 0..2 {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header("host", "login.example.test")
                        .extension(ConnectInfo(peer.parse::<std::net::SocketAddr>().unwrap()))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            statuses.push(response.status());
        }
        assert_ne!(statuses[0], StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert_eq!(statuses[1], StatusCode::TOO_MANY_REQUESTS, "{path}");
    }
    core.shutdown().await.unwrap();
}
