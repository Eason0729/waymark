use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use rustls_platform_verifier::BuilderVerifierExt;

/// Construct an API-token client for Cloudflare's HTTPS API.
/// Redirects and automatic retries are disabled; the provider worker owns recovery.
pub fn client(token: &str) -> Result<crate::Client, Box<dyn std::error::Error + Send + Sync>> {
    let http = http_client(token)?;
    Ok(crate::Client::new_with_client(
        "https://api.cloudflare.com/client/v4",
        http,
    ))
}

pub(crate) fn http_client(
    token: &str,
) -> Result<reqwest::Client, Box<dyn std::error::Error + Send + Sync>> {
    if token.is_empty() {
        return Err("Cloudflare API token is empty".into());
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))?;
    value.set_sensitive(true);
    let headers = HeaderMap::from_iter([(AUTHORIZATION, value)]);
    let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_platform_verifier()?
    .with_no_client_auth();
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?)
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn server(response: String) -> (crate::Client, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/client/v4", listener.local_addr().unwrap());
        let client = crate::Client::new_with_client(&base, http_client("test-token").unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut input = Vec::new();
            loop {
                let mut chunk = [0; 4096];
                let read = socket.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0);
                input.extend_from_slice(&chunk[..read]);
                let text = String::from_utf8_lossy(&input);
                if let Some((headers, body)) = text.split_once("\r\n\r\n") {
                    let size = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if body.len() >= size {
                        break;
                    }
                }
            }
            socket.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8(input).unwrap()
        });
        (client, task)
    }

    #[tokio::test]
    async fn generated_dns_request_preserves_cname_and_automatic_ttl() {
        let result = r#"{"success":true,"errors":[],"messages":[],"result":{"id":"abcdef0123456789abcdef0123456789","type":"CNAME","name":"app.example.test","content":"tunnel.cfargotunnel.com","ttl":1,"proxied":true}}"#;
        let (client, request) = server(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{result}", result.len())).await;
        let body = serde_json::from_value(serde_json::json!({
            "type": "CNAME", "name": "app.example.test", "content": "tunnel.cfargotunnel.com", "ttl": 1, "proxied": true
        })).unwrap();
        let zone = "0123456789abcdef0123456789abcdef".parse().unwrap();
        let response = client.create_dns_record(&zone, None, &body).await.unwrap();
        let response = serde_json::to_value(response.into_inner()).unwrap();
        assert_eq!(response["result"]["type"], "CNAME");
        assert_eq!(response["result"]["content"], "tunnel.cfargotunnel.com");
        let request = request.await.unwrap();
        assert!(request.starts_with(
            "POST /client/v4/zones/0123456789abcdef0123456789abcdef/dns_records HTTP/1.1\r\n"
        ));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer test-token\r\n")
        );
        let body: serde_json::Value =
            serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["type"], "CNAME");
        assert_eq!(body["ttl"], 1.0);
        assert_eq!(body["proxied"], true);
    }

    #[tokio::test]
    async fn generated_tunnel_token_response_is_decoded() {
        let body = r#"{"success":true,"errors":[],"messages":[],"result":"connector-token"}"#;
        let (client, request) = server(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())).await;
        let account = "0123456789abcdef0123456789abcdef".parse().unwrap();
        let tunnel = "00000000-0000-4000-8000-000000000001".parse().unwrap();
        let result = client.get_tunnel_token(&account, &tunnel).await.unwrap();
        assert_eq!(
            serde_json::to_value(result.into_inner()).unwrap()["result"],
            "connector-token"
        );
        assert!(request.await.unwrap().starts_with("GET /client/v4/accounts/0123456789abcdef0123456789abcdef/cfd_tunnel/00000000-0000-4000-8000-000000000001/token HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let (client, request) = server("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:1/untrusted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()).await;
        let account = "0123456789abcdef0123456789abcdef".parse().unwrap();
        let tunnel = "00000000-0000-4000-8000-000000000001".parse().unwrap();
        let error = client
            .get_tunnel_token(&account, &tunnel)
            .await
            .unwrap_err();
        assert!(
            matches!(error, progenitor_client::Error::UnexpectedResponse(response) if response.status() == reqwest::StatusCode::TEMPORARY_REDIRECT)
        );
        request.await.unwrap();
    }
}
