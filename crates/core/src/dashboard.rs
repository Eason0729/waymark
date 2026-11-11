//! Compile the SPA from its fixed build output and serve files before the index fallback.
use axum::{
    Router,
    body::Body,
    extract::Request,
    response::{IntoResponse, Response},
};
use http::{Method, StatusCode, header};
use rust_embed_for_web::{EmbedableFile, RustEmbed};
use waymark_management::Core;

#[derive(RustEmbed)]
#[folder = "../../target/dashboard/dist/"]
// Only uncompressed responses are served. Do not store unused compressed copies.
#[gzip = false]
#[br = false]
struct Dashboard;

pub(crate) fn router(core: Core) -> Router {
    let api = waymark_management::http::router(core.clone()).merge(waymark_interconnect::router(
        core.clone(),
        core.rate_limiter(),
    ));
    waymark_management::http::frontend_with_fallback(core, api, Router::new().fallback(serve))
}

async fn serve(request: Request) -> Response {
    let file = Dashboard::get(request.uri().path().strip_prefix('/').unwrap_or(""));
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return if file.is_some() {
            (
                StatusCode::METHOD_NOT_ALLOWED,
                [(header::ALLOW, "GET, HEAD")],
            )
                .into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    }
    let Some(file) = file.or_else(|| Dashboard::get("index.html")) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let data = file.data();
    Response::builder()
        .header(
            header::CONTENT_TYPE,
            file.mime_type().unwrap_or("application/octet-stream"),
        )
        .header(header::CONTENT_LENGTH, data.len())
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'")
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header(header::REFERRER_POLICY, "no-referrer")
        .body(if request.method() == Method::HEAD {
            Body::empty()
        } else {
            Body::from(data)
        })
        .expect("embedded asset headers")
}

#[cfg(test)]
#[allow(clippy::excessive_nesting)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, extract::ConnectInfo};
    use tower::ServiceExt;

    #[tokio::test]
    async fn embedded_files_and_spa_fallback_preserve_api_and_http_behavior() {
        let core = Core::in_memory(waymark_management::CoreConfig {
            zone: "example.test".into(),
            hostname: "dashboard.example.test".into(),
        })
        .await
        .unwrap();
        let app = router(core.clone());
        let index = Dashboard::get("index.html").unwrap();
        assert!(index.data_gzip().is_none());
        assert!(index.data_br().is_none());
        let favicon = Dashboard::get("favicon.svg").unwrap();
        for (method, path, status, expected) in [
            ("GET", "/favicon.svg", StatusCode::OK, favicon.data()),
            ("GET", "/account?tab=security", StatusCode::OK, index.data()),
            ("GET", "/unknown.js", StatusCode::OK, index.data()),
            ("HEAD", "/favicon.svg", StatusCode::OK, &b""[..]),
            ("HEAD", "/account", StatusCode::OK, &b""[..]),
            (
                "POST",
                "/favicon.svg",
                StatusCode::METHOD_NOT_ALLOWED,
                &b""[..],
            ),
            ("POST", "/account", StatusCode::NOT_FOUND, &b""[..]),
            ("GET", "/web/missing", StatusCode::NOT_FOUND, &b""[..]),
            ("GET", "/oauth/missing", StatusCode::NOT_FOUND, &b""[..]),
            (
                "GET",
                "/interconnect/missing",
                StatusCode::NOT_FOUND,
                &b""[..],
            ),
        ] {
            let response = app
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
            if status == StatusCode::OK {
                let length = if path == "/favicon.svg" {
                    favicon.data().len()
                } else {
                    index.data().len()
                };
                assert_eq!(
                    response.headers()[header::CONTENT_LENGTH],
                    length.to_string()
                );
                assert_eq!(response.headers()[header::X_FRAME_OPTIONS], "DENY");
                let mime = if path == "/favicon.svg" {
                    "image/svg+xml"
                } else {
                    "text/html"
                };
                assert_eq!(response.headers()[header::CONTENT_TYPE], mime);
            }
            assert_eq!(
                to_bytes(response.into_body(), 1024 * 1024).await.unwrap(),
                expected
            );
        }
        core.shutdown().await.unwrap();
    }
}
