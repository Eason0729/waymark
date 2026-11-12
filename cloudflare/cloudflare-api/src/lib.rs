//! High-level operations for Cloudflare DNS and remotely managed tunnels.
//!
//! Mutating requests are not retried automatically. After an ambiguous failure,
//! callers should inspect Cloudflare's state before deciding whether to retry.

use cloudflare_rest::types as t;
use std::num::NonZeroU64;
use uuid::Uuid;

/// Results requested per page; `next_page` accepts at most this many.
const PAGE_SIZE: NonZeroU64 = NonZeroU64::new(100).unwrap();

/// A Cloudflare API request or response could not be used.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The API client could not be constructed.
    #[error("cannot configure Cloudflare client: {0}")]
    Configuration(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// A supplied identifier, hostname, or service URL is invalid.
    #[error("invalid {0}")]
    InvalidInput(&'static str),
    /// Cloudflare rejected a request or the request failed in transit.
    #[error("Cloudflare {operation} failed: {source}")]
    Request {
        operation: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderError {
    pub code: i64,
    pub message: String,
}

trait ProviderMessages {
    fn errors(&self) -> Vec<ProviderError>;
}

macro_rules! provider_messages {
    ($($ty:ty),+ $(,)?) => {$ (
        impl ProviderMessages for $ty {
            fn errors(&self) -> Vec<ProviderError> {
                self.0.iter().map(|item| ProviderError {
                    code: item.code,
                    message: item.message.clone(),
                }).collect()
            }
        }
    )+};
}
provider_messages!(t::DnsRecordsMessages, t::TunnelMessages, t::TunnelMessages2);

/// Error bodies of rejected requests.
trait FailureBody {
    fn errors(&self) -> Vec<ProviderError>;
}
macro_rules! failure_bodies {
    ($($ty:ty),+ $(,)?) => {$ (
        impl FailureBody for $ty {
            fn errors(&self) -> Vec<ProviderError> {
                self.errors.iter().map(|item| ProviderError {
                    code: item.code,
                    message: item.message.clone(),
                }).collect()
            }
        }
    )+};
}
failure_bodies!(
    t::DnsRecordsApiResponseCommonFailure,
    t::TunnelApiResponseCommonFailure,
    t::TunnelApiResponseCommonFailure2,
);
/// Cloudflare documents no error list for a rejected DNS record deletion.
impl FailureBody for t::DeleteDnsRecordResponse {
    fn errors(&self) -> Vec<ProviderError> {
        Vec::new()
    }
}

/// Keep only Cloudflare's status and error list from a rejection; response headers are noise.
fn request<T: FailureBody + std::fmt::Debug + Send + Sync + 'static>(
    operation: &'static str,
    error: progenitor_client::Error<T>,
) -> Error {
    match error {
        progenitor_client::Error::ErrorResponse(response) => Error::Rejected {
            operation,
            status: response.status().as_u16(),
            errors: response.into_inner().errors(),
        },
        error => Error::Request {
            operation,
            source: Box::new(error),
        },
    }
}
fn success(
    ok: bool,
    operation: &'static str,
    messages: &impl ProviderMessages,
) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::Unsuccessful {
            operation,
            errors: messages.errors(),
        })
    }
}
fn account(id: &str) -> Result<t::TunnelAccountId, Error> {
    id.parse().map_err(|_| Error::InvalidInput("account ID"))
}
fn zone(id: &str) -> Result<t::DnsRecordsIdentifier, Error> {
    id.parse()
        .map_err(|_| Error::InvalidInput("DNS identifier"))
}

/// Cloudflare's tunnel information; operations remain on [`Cloudflare`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tunnel {
    pub id: Uuid,
    pub name: Option<String>,
    pub status: Option<String>,
}
impl TryFrom<t::TunnelCfdTunnel> for Tunnel {
    type Error = Error;
    fn try_from(value: t::TunnelCfdTunnel) -> Result<Self, Error> {
        Ok(Self {
            id: value.id.ok_or(Error::InvalidResponse("tunnel ID"))?.0,
            name: value.name.map(|v| v.0),
            status: value.status.map(|v| v.to_string()),
        })
    }
}

/// DNS record data returned by Cloudflare, including its ID and record type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecord {
    pub id: String,
    pub name: String,
    pub record_type: String,
    pub content: Option<String>,
    pub proxied: Option<bool>,
}
impl From<t::DnsRecordsDnsRecordResponse> for DnsRecord {
    fn from(value: t::DnsRecordsDnsRecordResponse) -> Self {
        Self {
            id: value.id.to_string(),
            name: value.name.to_string(),
            record_type: value.type_.to_string(),
            content: value.content,
            proxied: value.proxied.map(|v| v.0),
        }
    }
}

/// A public hostname and its HTTP service, reached through a URL or Unix socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRoute {
    pub hostname: String,
    pub service: String,
}

/// Client for DNS records and remotely managed Cloudflare tunnels.
#[derive(Clone)]
pub struct Cloudflare {
    client: cloudflare_rest::Client,
}
impl Cloudflare {
    /// Create an HTTPS client authenticated with a Cloudflare API token.
    pub fn new(token: &str) -> Result<Self, Error> {
        Ok(Self::from_client(
            cloudflare_rest::client(token).map_err(Error::Configuration)?,
        ))
    }
    /// Use a configured REST client, for example with a local test server.
    pub fn from_client(client: cloudflare_rest::Client) -> Self {
        Self { client }
    }

    /// Create a remotely managed tunnel. Its token and ingress are separate operations.
    pub async fn create_tunnel(&self, account_id: &str, name: &str) -> Result<Tunnel, Error> {
        if name.is_empty() {
            return Err(Error::InvalidInput("tunnel name"));
        }
        let body = t::CreateTunnelBody {
            config_src: Some(t::TunnelConfigSrc::Cloudflare),
            name: t::TunnelTunnelName(name.into()),
            tunnel_secret: None,
        };
        let r = self
            .client
            .create_tunnel(&account(account_id)?, &body)
            .await
            .map_err(|e| request("create tunnel", e))?
            .into_inner();
        success(r.success, "create tunnel", &r.errors)?;
        r.result.try_into()
    }
    /// Retrieve a tunnel by ID.
    pub async fn tunnel(&self, account_id: &str, id: Uuid) -> Result<Tunnel, Error> {
        let r = self
            .client
            .get_tunnel(&account(account_id)?, &t::TunnelTunnelId(id))
            .await
            .map_err(|e| request("get tunnel", e))?
            .into_inner();
        success(r.success, "get tunnel", &r.errors)?;
        r.result.try_into()
    }
    /// Retrieve the credential used to run a remotely managed tunnel.
    pub async fn tunnel_token(&self, account_id: &str, id: Uuid) -> Result<String, Error> {
        let r = self
            .client
            .get_tunnel_token(&account(account_id)?, &t::TunnelTunnelId(id))
            .await
            .map_err(|e| request("get tunnel token", e))?
            .into_inner();
        success(r.success, "get tunnel token", &r.errors)?;
        Ok(r.result.0)
    }
    /// Delete a tunnel by ID. Cloudflare may require active connections to stop first.
    pub async fn delete_tunnel(&self, account_id: &str, id: Uuid) -> Result<(), Error> {
        let r = self
            .client
            .delete_tunnel(&account(account_id)?, &t::TunnelTunnelId(id))
            .await
            .map_err(|e| request("delete tunnel", e))?
            .into_inner();
        success(r.success, "delete tunnel", &r.errors)
    }
    /// List non-deleted tunnels, fetching all pages.
    pub async fn tunnels(&self, account_id: &str) -> Result<Vec<Tunnel>, Error> {
        let account = account(account_id)?;
        let mut page = NonZeroU64::MIN;
        let mut all = Vec::new();
        loop {
            let r = self
                .client
                .list_tunnels(
                    &account,
                    None,
                    None,
                    None,
                    Some(false),
                    None,
                    Some(&t::TunnelPageNumber(page)),
                    Some(&t::TunnelPerPage(PAGE_SIZE)),
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .map_err(|e| request("list tunnels", e))?
                .into_inner();
            success(r.success, "list tunnels", &r.errors)?;
            let count = r.result.len();
            all.extend(
                r.result
                    .into_iter()
                    .map(Tunnel::try_from)
                    .collect::<Result<Vec<_>, _>>()?,
            );
            let per_page = r.result_info.and_then(|info| info.per_page);
            if !next_page(count, per_page, "list tunnels")? {
                break;
            }
            page = page
                .checked_add(1)
                .ok_or(Error::InvalidResponse("tunnel pagination"))?;
        }
        Ok(all)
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
            ingress.push(t::TunnelIngressRule {
                hostname: Some(route.hostname.clone()),
                path: None,
                service: route.service.clone(),
                origin_request: None,
            });
        }
        ingress.push(t::TunnelIngressRule {
            hostname: None,
            path: None,
            service: "http_status:404".into(),
            origin_request: None,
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
        self.replace_ingress(
            account_id,
            id,
            vec![t::TunnelIngressRule {
                hostname: None,
                path: None,
                service: service.into(),
                origin_request: None,
            }],
        )
        .await
    }

    async fn replace_ingress(
        &self,
        account_id: &str,
        id: Uuid,
        ingress: Vec<t::TunnelIngressRule>,
    ) -> Result<(), Error> {
        let body = t::UpdateTunnelConfigurationBody {
            config: Some(t::TunnelConfig {
                ingress,
                origin_request: None,
                warp_routing: None,
            }),
        };
        let account = account_id
            .parse()
            .map_err(|_| Error::InvalidInput("account ID"))?;
        let r = self
            .client
            .update_tunnel_configuration(&account, &t::TunnelTunnelId2(id), &body)
            .await
            .map_err(|e| request("replace tunnel configuration", e))?
            .into_inner();
        success(r.success, "replace tunnel configuration", &r.errors)?;
        if r.result.is_none() {
            return Err(Error::InvalidResponse("replace tunnel configuration"));
        }
        Ok(())
    }
    /// List DNS records, optionally filtering by exact hostname, fetching all pages.
    pub async fn dns_records(
        &self,
        zone_id: &str,
        hostname: Option<&str>,
    ) -> Result<Vec<DnsRecord>, Error> {
        let zone = zone(zone_id)?;
        let mut page = NonZeroU64::MIN;
        let mut all = Vec::new();
        loop {
            let r = self
                .client
                .list_dns_records(
                    &zone,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    hostname,
                    None,
                    None,
                    Some(&t::DnsRecordsPage(page)),
                    Some(&t::DnsRecordsPerPage(PAGE_SIZE)),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .map_err(|e| request("list DNS records", e))?
                .into_inner();
            success(r.success, "list DNS records", &r.errors)?;
            let count = r.result.len();
            all.extend(r.result.into_iter().map(DnsRecord::from));
            let per_page = r.result_info.and_then(|info| info.per_page);
            if !next_page(count, per_page, "list DNS records")? {
                break;
            }
            page = page
                .checked_add(1)
                .ok_or(Error::InvalidResponse("DNS pagination"))?;
        }
        Ok(all)
    }
    /// Create a proxied CNAME to a tunnel. Existing records are not modified.
    pub async fn create_tunnel_dns_record(
        &self,
        zone_id: &str,
        hostname: &str,
        tunnel_id: Uuid,
    ) -> Result<DnsRecord, Error> {
        let body = dns_body(hostname, tunnel_id)?;
        let r = self
            .client
            .create_dns_record(&zone(zone_id)?, None, &body)
            .await
            .map_err(|e| request("create DNS record", e))?
            .into_inner();
        success(r.success, "create DNS record", &r.errors)?;
        Ok(r.result
            .ok_or(Error::InvalidResponse("create DNS record"))?
            .into())
    }
    /// Retrieve a DNS record by ID.
    pub async fn dns_record(&self, zone_id: &str, record_id: &str) -> Result<DnsRecord, Error> {
        let r = self
            .client
            .get_dns_record(&zone(zone_id)?, &zone(record_id)?, None)
            .await
            .map_err(|e| request("get DNS record", e))?
            .into_inner();
        success(r.success, "get DNS record", &r.errors)?;
        Ok(r.result
            .ok_or(Error::InvalidResponse("get DNS record"))?
            .into())
    }
    /// Replace the specified DNS record with a proxied CNAME to a tunnel.
    pub async fn replace_tunnel_dns_record(
        &self,
        zone_id: &str,
        record_id: &str,
        hostname: &str,
        tunnel_id: Uuid,
    ) -> Result<DnsRecord, Error> {
        let body = dns_body(hostname, tunnel_id)?;
        let r = self
            .client
            .update_dns_record(&zone(zone_id)?, &zone(record_id)?, None, &body)
            .await
            .map_err(|e| request("replace DNS record", e))?
            .into_inner();
        success(r.success, "replace DNS record", &r.errors)?;
        Ok(r.result
            .ok_or(Error::InvalidResponse("replace DNS record"))?
            .into())
    }
    /// Delete the specified DNS record; no hostname-based deletion is performed.
    pub async fn delete_dns_record(&self, zone_id: &str, record_id: &str) -> Result<(), Error> {
        let r = self
            .client
            .delete_dns_record(&zone(zone_id)?, &zone(record_id)?)
            .await
            .map_err(|e| request("delete DNS record", e))?
            .into_inner();
        if r.result.is_none() {
            return Err(Error::InvalidResponse("delete DNS record"));
        }
        Ok(())
    }
}

fn validate_http_service(service: &str) -> Result<(), Error> {
    let url = reqwest::Url::parse(service).map_err(|_| Error::InvalidInput("HTTP service URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        if url.scheme() == "unix"
            && url.host().is_none()
            && url.path().starts_with('/')
            && url.path() != "/"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
        {
            return Ok(());
        }
        return Err(Error::InvalidInput("HTTP service URL"));
    }
    Ok(())
}

fn dns_body(hostname: &str, id: Uuid) -> Result<t::DnsRecordsDnsRecordPost, Error> {
    if !valid_hostname(hostname) {
        return Err(Error::InvalidInput("DNS hostname"));
    }
    Ok(t::DnsRecordsDnsRecordPost {
        name: hostname
            .parse()
            .map_err(|_| Error::InvalidInput("DNS hostname"))?,
        type_: t::DnsRecordsType::Cname,
        content: Some(format!("{id}.cfargotunnel.com")),
        proxied: Some(t::DnsRecordsProxied(true)),
        // TTL 1 is automatic.
        ttl: Some(t::DnsRecordsTtl(NonZeroU64::MIN)),
        comment: None,
        priority: None,
        settings: None,
        tags: None,
        data: Default::default(),
        extra: Default::default(),
    })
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
    let per_page = per_page.unwrap_or(100.0);
    if !per_page.is_finite()
        || !(1.0..=100.0).contains(&per_page)
        || per_page.fract() != 0.0
        || count as f64 > per_page
    {
        return Err(Error::InvalidResponse(operation));
    }
    // total_count can include records outside a filter. A full page may have a
    // successor even when no total is reported, so fetch one more in that case.
    Ok(count as f64 == per_page)
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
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
    fn unsuccessful_responses_keep_provider_errors() {
        let messages = t::DnsRecordsMessages(vec![t::DnsRecordsMessagesItem {
            code: 10000,
            message: "authentication error".into(),
            documentation_url: None,
            source: None,
        }]);
        assert!(matches!(success(false, "list DNS records", &messages),
            Err(Error::Unsuccessful { operation: "list DNS records", errors })
            if errors == vec![ProviderError { code: 10000, message: "authentication error".into() }]));
    }
}
