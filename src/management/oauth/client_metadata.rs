//! Client ID Metadata Documents: bounded HTTPS fetches with validated, pinned DNS addresses.
use super::{OAuthClientMetadata, validation::client_url};
use crate::management::authentication::{AuthError, AuthResult, ErrorKind};
use futures_util::StreamExt;
use rustls_platform_verifier::BuilderVerifierExt;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::Semaphore;

const MAXIMUM_BYTES: usize = 64 * 1024;
static FETCHES: Semaphore = Semaphore::const_new(8);
static TLS_CONFIG: OnceLock<rustls::ClientConfig> = OnceLock::new();

fn client_tls() -> AuthResult<rustls::ClientConfig> {
    if let Some(config) = TLS_CONFIG.get() {
        return Ok(config.clone());
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(unavailable)?
    .with_platform_verifier()
    .map_err(unavailable)?
    .with_no_client_auth();
    Ok(TLS_CONFIG.get_or_init(|| config).clone())
}

/// Failures are logged with their cause; the client only receives the error code.
#[tracing::instrument(skip_all, fields(client_id = %client_id))]
pub async fn fetch_client_metadata(client_id: &str) -> AuthResult<OAuthClientMetadata> {
    fetch_document(client_url(client_id)?).await
}

async fn fetch_document<T: serde::de::DeserializeOwned>(url: reqwest::Url) -> AuthResult<T> {
    let _permit = FETCHES
        .try_acquire()
        .map_err(|_| unavailable("too many concurrent fetches"))?;
    tokio::time::timeout(Duration::from_secs(5), async {
        let host = url.host_str().expect("validated host");
        let dns_host = host.trim_start_matches('[').trim_end_matches(']');
        let addresses = pinned_addresses(
            host,
            tokio::net::lookup_host((dns_host, url.port_or_known_default().unwrap())).await,
        )?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(client_tls()?)
            .no_proxy()
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(host, &addresses)
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(unavailable)?;
        let response = http
            .get(url)
            .header("accept", "application/json")
            .send()
            .await
            .map_err(unavailable)?;
        document(response).await
    })
    .await
    .map_err(|_| unavailable("timed out"))?
}

/// A failed lookup and a non-public address return the same error, so the response does not
/// reveal which names Core's resolver knows.
fn pinned_addresses(
    host: &str,
    lookup: std::io::Result<impl Iterator<Item = SocketAddr>>,
) -> AuthResult<Vec<SocketAddr>> {
    let addresses: Vec<SocketAddr> = lookup
        .map_err(|cause| invalid(format_args!("{host} does not resolve: {cause}")))?
        .take(65)
        .collect();
    if addresses.is_empty()
        || addresses.len() > 64
        || addresses
            .iter()
            .any(|address| !public_address(address.ip()))
    {
        return Err(invalid(format_args!(
            "{host} resolves to no address, too many addresses or a non-public address"
        )));
    }
    Ok(addresses)
}

fn unavailable(cause: impl std::fmt::Display) -> AuthError {
    tracing::warn!(%cause, "Client metadata unavailable");
    AuthError::new(ErrorKind::Unavailable, "oauth_metadata_unavailable")
}

fn invalid(cause: impl std::fmt::Display) -> AuthError {
    tracing::warn!(%cause, "Client metadata invalid");
    AuthError::new(ErrorKind::InvalidRequest, "oauth_client_invalid")
}

async fn document<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> AuthResult<T> {
    if !response.status().is_success() {
        return Err(invalid(format_args!("status {}", response.status())));
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAXIMUM_BYTES as u64)
    {
        return Err(invalid("document too large"));
    }
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if content_type != "application/json"
        && !(content_type.starts_with("application/") && content_type.ends_with("+json"))
    {
        return Err(invalid(format_args!("content type {content_type:?}")));
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(unavailable)?;
        if chunk.len() > MAXIMUM_BYTES - bytes.len() {
            return Err(invalid("document too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(invalid)
}

fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || a == 100 && (64..=127).contains(&b)
                || a == 169 && b == 254
                || a == 172 && (16..=31).contains(&b)
                || a == 192 && (b == 0 && (c == 0 || c == 2) || b == 168 || b == 88 && c == 99)
                || a == 198 && (b == 18 || b == 19 || b == 51 && c == 100)
                || a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            s[0] & 0xe000 == 0x2000
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && (s[1] <= 0x1ff || s[1] == 0xdb8))
                && !(s[0] == 0x3fff && s[1] & 0xf000 == 0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::public_address;
    #[tokio::test]
    async fn metadata_response_is_json_bounded_and_never_follows_redirects() {
        use super::{MAXIMUM_BYTES, document};
        use axum::{Router, body::Body, response::Response, routing::get};
        let json = serde_json::json!({"client_id":"https://client.example/metadata","redirect_uris":["https://client.example/callback"]}).to_string();
        let router = Router::new()
            .route(
                "/valid",
                get(move || async move {
                    Response::builder()
                        .header("content-type", "application/client+json; charset=utf-8")
                        .body(Body::from(json))
                        .unwrap()
                }),
            )
            .route(
                "/redirect",
                get(|| async {
                    Response::builder()
                        .status(302)
                        .header("location", "/valid")
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/html",
                get(|| async {
                    Response::builder()
                        .header("content-type", "text/html")
                        .body(Body::from("{}"))
                        .unwrap()
                }),
            )
            .route(
                "/large",
                get(|| async {
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(Body::from(vec![b' '; MAXIMUM_BYTES + 1]))
                        .unwrap()
                }),
            )
            .route(
                "/stream",
                get(|| async {
                    let stream = futures_util::stream::iter(
                        (0..65).map(|_| Ok::<_, std::io::Error>(vec![b' '; 1024])),
                    );
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(Body::from_stream(stream))
                        .unwrap()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async {
            axum::serve(listener, router).await.unwrap();
        });
        // Test the response decoder with loopback; production resolves and pins public IPs first.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        for path in ["valid", "redirect", "html", "large", "stream"] {
            let response = client
                .get(format!("http://{address}/{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(
                document::<super::OAuthClientMetadata>(response)
                    .await
                    .is_ok(),
                path == "valid",
                "{path}"
            );
        }
        server.abort();
    }
    #[test]
    fn metadata_dns_cannot_reach_private_or_special_networks() {
        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "192.88.99.1",
            "203.0.113.1",
            "224.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
            "64:ff9b::a00:1",
            "2001:db8::1",
            "2002:a00:1::1",
            "3fff::1",
        ] {
            assert!(!public_address(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert!(public_address(ip.parse().unwrap()), "{ip}");
        }
    }
    #[test]
    fn an_unresolvable_host_fails_like_a_non_public_one() {
        use super::pinned_addresses;
        use std::{iter, net::SocketAddr};
        let unresolvable = pinned_addresses(
            "unknown",
            Err::<iter::Empty<SocketAddr>, _>(std::io::Error::other("no such host")),
        )
        .unwrap_err();
        let private = pinned_addresses(
            "raspberrypi",
            Ok(iter::once("192.168.1.2:443".parse().unwrap())),
        )
        .unwrap_err();
        assert_eq!(
            (unresolvable.kind, unresolvable.code),
            (private.kind, private.code)
        );
        assert!(pinned_addresses("public", Ok(iter::once("1.1.1.1:443".parse().unwrap()))).is_ok());
    }
}
