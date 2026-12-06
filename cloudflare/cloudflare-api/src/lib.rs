//! High-level operations for Cloudflare DNS and remotely managed tunnels.
//!
//! Mutating requests are not retried automatically. After an ambiguous failure,
//! callers should inspect Cloudflare's state before deciding whether to retry.

use std::time::Duration;

use reqwest::{
    Method, Url,
    header::{AUTHORIZATION, HeaderMap, HeaderValue},
};
use rustls_platform_verifier::BuilderVerifierExt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use uuid::Uuid;

const API: &str = "https://api.cloudflare.com/client/v4";
/// Results requested per page; Cloudflare accepts at most 100.
const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 1_000;

/// A Cloudflare API request or response could not be used.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The API client could not be constructed.
    #[error("cannot configure Cloudflare client: {0}")]
    Configuration(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// A supplied identifier, hostname, or service URL is invalid.
    #[error("invalid {0}")]
    InvalidInput(&'static str),
    /// The request failed in transit.
    #[error("Cloudflare {operation} failed: {source}")]
    Request {
        operation: &'static str,
        #[source]
        source: reqwest::Error,
    },
    /// Cloudflare returned a success response that lacks required information.
    #[error("invalid Cloudflare response for {0}")]
    InvalidResponse(&'static str),
    /// Cloudflare answered with an error status, for example an invalid or underprivileged token.
    #[error(
        "Cloudflare rejected {operation} (HTTP {status}): {}",
        ProviderErrors(errors)
    )]
    Rejected {
        operation: &'static str,
        status: u16,
        errors: Vec<ProviderError>,
    },
    /// Cloudflare returned a response with success set to false.
    #[error(
        "Cloudflare reported failure for {operation}: {}",
        ProviderErrors(errors)
    )]
    Unsuccessful {
        operation: &'static str,
        errors: Vec<ProviderError>,
    },
}

/// Cloudflare's errors as `code message` pairs, the form its documentation lists.
struct ProviderErrors<'a>(&'a [ProviderError]);
impl std::fmt::Display for ProviderErrors<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            return f.write_str("no error details");
        }
        for (index, error) in self.0.iter().enumerate() {
            let separator = if index == 0 { "" } else { "; " };
            write!(f, "{separator}{} {}", error.code, error.message)?;
        }
        Ok(())
    }
}

/// Error code and message returned by Cloudflare.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ProviderError {
    pub code: i64,
    pub message: String,
}

/// Cloudflare's response envelope.
#[derive(Deserialize)]
struct Envelope<T> {
    success: Option<bool>,
    #[serde(default)]
    errors: Vec<ProviderError>,
    result: Option<T>,
    result_info: Option<ResultInfo>,
}

#[derive(Deserialize)]
struct ResultInfo {
    per_page: Option<f64>,
}

/// Cloudflare's tunnel information; operations remain on [`Cloudflare`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Tunnel {
    pub id: Uuid,
    pub name: Option<String>,
    pub status: Option<String>,
}

/// DNS record data returned by Cloudflare, including its ID and record type.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct DnsRecord {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub content: Option<String>,
    pub proxied: Option<bool>,
}

/// A public hostname and its HTTP service, reached through a URL or Unix socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRoute {
    pub hostname: String,
    pub service: String,
}

#[derive(Serialize)]
struct IngressRule {
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<String>,
    service: String,
}

/// Client for DNS records and remotely managed Cloudflare tunnels.
#[derive(Clone)]
pub struct Cloudflare {
    http: reqwest::Client,
    base: String,
}
impl Cloudflare {
    /// Create an HTTPS client authenticated with a Cloudflare API token.
    /// Redirects and automatic retries are disabled; the caller owns recovery.
    pub fn new(token: &str) -> Result<Self, Error> {
        Ok(Self::with_client(
            API,
            http_client(token).map_err(Error::Configuration)?,
        ))
    }

    /// Use a configured HTTP client and API base URL, for example a local test server.
    pub fn with_client(base: impl Into<String>, http: reqwest::Client) -> Self {
        let mut base = base.into();
        base.truncate(base.trim_end_matches('/').len());
        Self { http, base }
    }

    async fn send<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Envelope<T>, Error> {
        let url = Url::parse(&format!("{}{path}", self.base))
            .map_err(|_| Error::InvalidInput("Cloudflare URL"))?;
        let mut request = self.http.request(method, url).query(query);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|source| Error::Request { operation, source })?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .map_err(|source| Error::Request { operation, source })?;
        if !status.is_success() {
            // Keep only Cloudflare's status and error list; other bodies carry no detail.
            let errors = serde_json::from_slice::<Envelope<Value>>(&bytes)
                .map(|body| body.errors)
                .unwrap_or_default();
            return Err(Error::Rejected {
                operation,
                status: status.as_u16(),
                errors,
            });
        }
        let envelope: Envelope<T> =
            serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse(operation))?;
        match envelope.success {
            Some(true) => Ok(envelope),
            Some(false) => Err(Error::Unsuccessful {
                operation,
                errors: envelope.errors,
            }),
            None => Err(Error::InvalidResponse(operation)),
        }
    }

    async fn result<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<T, Error> {
        self.send(operation, method, path, &[], body)
            .await?
            .result
            .ok_or(Error::InvalidResponse(operation))
    }

    async fn list<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        path: &str,
        filters: &[(&str, String)],
    ) -> Result<Vec<T>, Error> {
        let mut all = Vec::new();
        for page in 1..=MAX_PAGES {
            let mut query = filters.to_vec();
            query.push(("page", page.to_string()));
            query.push(("per_page", PAGE_SIZE.to_string()));
            let response = self
                .send::<Vec<T>>(operation, Method::GET, path, &query, None)
                .await?;
            let items = response.result.unwrap_or_default();
            let count = items.len();
            all.extend(items);
            let per_page = response.result_info.and_then(|info| info.per_page);
            if !next_page(count, per_page, operation)? {
                return Ok(all);
            }
        }
        Err(Error::InvalidResponse(operation))
    }

    /// Create a remotely managed tunnel. Its token and ingress are separate operations.
    pub async fn create_tunnel(&self, account_id: &str, name: &str) -> Result<Tunnel, Error> {
        if name.is_empty() {
            return Err(Error::InvalidInput("tunnel name"));
        }
        let path = format!("/accounts/{}/cfd_tunnel", account(account_id)?);
        let body = json!({"name": name, "config_src": "cloudflare"});
        self.result("create tunnel", Method::POST, &path, Some(body))
            .await
    }

    /// Retrieve a tunnel by ID.
    pub async fn tunnel(&self, account_id: &str, id: Uuid) -> Result<Tunnel, Error> {
        let path = format!("/accounts/{}/cfd_tunnel/{id}", account(account_id)?);
        self.result("get tunnel", Method::GET, &path, None).await
    }

    /// Retrieve the credential used to run a remotely managed tunnel.
    pub async fn tunnel_token(&self, account_id: &str, id: Uuid) -> Result<String, Error> {
        let path = format!("/accounts/{}/cfd_tunnel/{id}/token", account(account_id)?);
        self.result("get tunnel token", Method::GET, &path, None)
            .await
    }

    /// Delete a tunnel by ID. Cloudflare may require active connections to stop first.
    pub async fn delete_tunnel(&self, account_id: &str, id: Uuid) -> Result<(), Error> {
        let path = format!("/accounts/{}/cfd_tunnel/{id}", account(account_id)?);
        self.send::<Value>("delete tunnel", Method::DELETE, &path, &[], None)
            .await
            .map(drop)
    }

    /// List non-deleted tunnels, fetching all pages.
    pub async fn tunnels(&self, account_id: &str) -> Result<Vec<Tunnel>, Error> {
        self.list_tunnels(account_id, &[]).await
    }

    pub async fn tunnels_named(&self, account_id: &str, name: &str) -> Result<Vec<Tunnel>, Error> {
        self.list_tunnels(account_id, &[("name", name.to_owned())])
            .await
    }

    pub async fn tunnel_exists(&self, account_id: &str, id: Uuid) -> Result<bool, Error> {
        Ok(self
            .list_tunnels(account_id, &[("uuid", id.to_string())])
            .await?
            .iter()
            .any(|tunnel| tunnel.id == id))
    }

    async fn list_tunnels(
        &self,
        account_id: &str,
        filters: &[(&str, String)],
    ) -> Result<Vec<Tunnel>, Error> {
        let path = format!("/accounts/{}/cfd_tunnel", account(account_id)?);
        let mut query = vec![("is_deleted", "false".to_owned())];
        query.extend_from_slice(filters);
        self.list("list tunnels", &path, &query).await
    }

    /// Replace the entire remotely managed tunnel configuration with these HTTP(S)
    /// routes and a final 404 rule. Existing ingress and origin settings are replaced.
    pub async fn replace_http_routes(
        &self,
        account_id: &str,
        id: Uuid,
        routes: &[HttpRoute],
    ) -> Result<(), Error> {
        let mut ingress = Vec::with_capacity(routes.len() + 1);
        for route in routes {
            if !valid_hostname(&route.hostname) {
                return Err(Error::InvalidInput("route hostname"));
            }
            validate_http_service(&route.service)?;
            ingress.push(IngressRule {
                hostname: Some(route.hostname.clone()),
                service: route.service.clone(),
            });
        }
        ingress.push(IngressRule {
            hostname: None,
            service: "http_status:404".into(),
        });
        self.replace_ingress(account_id, id, ingress).await
    }

    /// Replace the entire remotely managed tunnel configuration with one
    /// catch-all HTTP(S) service. Existing ingress and origin settings are replaced.
    pub async fn replace_http_service(
        &self,
        account_id: &str,
        id: Uuid,
        service: &str,
    ) -> Result<(), Error> {
        validate_http_service(service)?;
        let ingress = vec![IngressRule {
            hostname: None,
            service: service.into(),
        }];
        self.replace_ingress(account_id, id, ingress).await
    }

    async fn replace_ingress(
        &self,
        account_id: &str,
        id: Uuid,
        ingress: Vec<IngressRule>,
    ) -> Result<(), Error> {
        let path = format!(
            "/accounts/{}/cfd_tunnel/{id}/configurations",
            account(account_id)?
        );
        let body = json!({"config": {"ingress": ingress}});
        self.result::<Value>(
            "replace tunnel configuration",
            Method::PUT,
            &path,
            Some(body),
        )
        .await
        .map(drop)
    }

    /// List DNS records, optionally filtering by exact hostname, fetching all pages.
    pub async fn dns_records(
        &self,
        zone_id: &str,
        hostname: Option<&str>,
    ) -> Result<Vec<DnsRecord>, Error> {
        let path = format!("/zones/{}/dns_records", identifier(zone_id)?);
        let filters: Vec<_> = hostname
            .map(|name| ("name.exact", name.to_owned()))
            .into_iter()
            .collect();
        self.list("list DNS records", &path, &filters).await
    }

    /// Create a proxied CNAME to a tunnel. Existing records are not modified.
    pub async fn create_tunnel_dns_record(
        &self,
        zone_id: &str,
        hostname: &str,
        tunnel_id: Uuid,
    ) -> Result<DnsRecord, Error> {
        let path = format!("/zones/{}/dns_records", identifier(zone_id)?);
        let body = dns_body(hostname, tunnel_id)?;
        self.result("create DNS record", Method::POST, &path, Some(body))
            .await
    }

    /// Retrieve a DNS record by ID.
    pub async fn dns_record(&self, zone_id: &str, record_id: &str) -> Result<DnsRecord, Error> {
        let path = record_path(zone_id, record_id)?;
        self.result("get DNS record", Method::GET, &path, None)
            .await
    }

    /// Replace the specified DNS record with a proxied CNAME to a tunnel.
    pub async fn replace_tunnel_dns_record(
        &self,
        zone_id: &str,
        record_id: &str,
        hostname: &str,
        tunnel_id: Uuid,
    ) -> Result<DnsRecord, Error> {
        let path = record_path(zone_id, record_id)?;
        let body = dns_body(hostname, tunnel_id)?;
        self.result("replace DNS record", Method::PUT, &path, Some(body))
            .await
    }

    /// Delete the specified DNS record; no hostname-based deletion is performed.
    pub async fn delete_dns_record(&self, zone_id: &str, record_id: &str) -> Result<(), Error> {
        let path = record_path(zone_id, record_id)?;
        self.result::<Value>("delete DNS record", Method::DELETE, &path, None)
            .await
            .map(drop)
    }
}

fn strict_pq_tls_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    provider
}

fn http_client(token: &str) -> Result<reqwest::Client, Box<dyn std::error::Error + Send + Sync>> {
    if token.is_empty() {
        return Err("Cloudflare API token is empty".into());
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))?;
    value.set_sensitive(true);
    let headers = HeaderMap::from_iter([(AUTHORIZATION, value)]);
    let tls =
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(strict_pq_tls_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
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

/// Cloudflare account, zone, and DNS record identifiers are 32 hexadecimal characters.
pub fn valid_identifier(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit())
}

fn identifier(id: &str) -> Result<&str, Error> {
    if valid_identifier(id) {
        Ok(id)
    } else {
        Err(Error::InvalidInput("DNS identifier"))
    }
}

fn account(id: &str) -> Result<&str, Error> {
    identifier(id).map_err(|_| Error::InvalidInput("account ID"))
}

fn record_path(zone_id: &str, record_id: &str) -> Result<String, Error> {
    Ok(format!(
        "/zones/{}/dns_records/{}",
        identifier(zone_id)?,
        identifier(record_id)?
    ))
}

/// An HTTP(S) origin with no path, or a `unix:` socket path, without credentials, query, or
/// fragment.
pub fn valid_http_service(service: &str) -> bool {
    let Ok(url) = Url::parse(service) else {
        return false;
    };
    let plain = url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    let http =
        matches!(url.scheme(), "http" | "https") && url.host_str().is_some() && url.path() == "/";
    let unix = url.scheme() == "unix"
        && url.host().is_none()
        && url.path().starts_with('/')
        && url.path() != "/";
    plain && (http || unix)
}

fn validate_http_service(service: &str) -> Result<(), Error> {
    if valid_http_service(service) {
        Ok(())
    } else {
        Err(Error::InvalidInput("HTTP service URL"))
    }
}

/// The CNAME target that routes a hostname to a tunnel.
pub fn tunnel_dns_target(tunnel_id: Uuid) -> String {
    format!("{tunnel_id}.cfargotunnel.com")
}

fn dns_body(hostname: &str, id: Uuid) -> Result<Value, Error> {
    if !valid_hostname(hostname) {
        return Err(Error::InvalidInput("DNS hostname"));
    }
    // TTL 1 is automatic.
    Ok(json!({
        "type": "CNAME",
        "name": hostname,
        "content": tunnel_dns_target(id),
        "proxied": true,
        "ttl": 1,
    }))
}

fn valid_hostname(hostname: &str) -> bool {
    !hostname.is_empty()
        && hostname.len() <= 253
        && hostname.is_ascii()
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

fn next_page(count: usize, per_page: Option<f64>, operation: &'static str) -> Result<bool, Error> {
    if count == 0 {
        return Ok(false);
    }
    let per_page = per_page.unwrap_or(PAGE_SIZE as f64);
    if !per_page.is_finite()
        || !(1.0..=PAGE_SIZE as f64).contains(&per_page)
        || per_page.fract() != 0.0
        || count as f64 > per_page
    {
        return Err(Error::InvalidResponse(operation));
    }
    // total_count can include records outside a filter. A full page may have a
    // successor even when no total is reported, so fetch one more in that case.
    Ok(count as f64 == per_page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames_follow_the_waymark_registration_rules() {
        assert!(valid_hostname("app.example.test"));
        for host in [
            "",
            "*.example.test",
            "bad..example",
            "-app.example",
            "app.example.",
            "App.example",
            "app/example",
        ] {
            assert!(!valid_hostname(host), "accepted {host:?}");
        }
        assert!(!valid_hostname(&format!("{}.example", "a".repeat(64))));
    }

    #[test]
    fn strict_tls_provider_permits_only_pq_kx_and_256bit_tls13_suites() {
        let provider = strict_pq_tls_provider();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(provider.cipher_suites.len(), 2);
        assert!(provider.cipher_suites.iter().all(|suite| matches!(
            suite.suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        )));
    }

    #[test]
    fn identifiers_are_validated_before_building_paths() {
        assert!(identifier("0123456789abcdef0123456789abcdef").is_ok());
        assert!(identifier("../zones").is_err());
        assert!(identifier("0123456789abcdef0123456789abcdeg").is_err());
    }
}
