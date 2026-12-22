//! Compatible DNS writes are recognized by exact hostname and tunnel target.
use cloudflare_api::DnsRecord;

use super::*;

/// What publishing does with the DNS records Cloudflare lists at the hostname.
#[derive(Debug, PartialEq, Eq)]
enum RecordAction<'a> {
    /// The proxied CNAME to the tunnel exists.
    Keep,
    /// Replace the tunnel CNAME record with this ID.
    Replace(&'a str),
    Create,
}

/// Waymark only writes CNAMEs to tunnels; any other record at the hostname is not its own.
fn record_action<'a>(
    records: &'a [DnsRecord],
    hostname: &str,
    target: &str,
) -> Result<RecordAction<'a>> {
    match records.iter().find(|dns| dns.record_type == "CNAME") {
        Some(dns) if is_tunnel_record(dns, hostname, target) && dns.proxied == Some(true) => {
            Ok(RecordAction::Keep)
        }
        Some(dns) if targets_any_tunnel(dns) => Ok(RecordAction::Replace(&dns.id)),
        None if records.is_empty() => Ok(RecordAction::Create),
        _ => Err(Error::DnsRecordConflict),
    }
}

fn targets_any_tunnel(record: &DnsRecord) -> bool {
    record.content.as_ref().is_some_and(|content| {
        content
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .ends_with(".cfargotunnel.com")
    })
}

/// A CNAME from `hostname` to the tunnel's DNS target.
fn is_tunnel_record(record: &DnsRecord, hostname: &str, target: &str) -> bool {
    record.name.eq_ignore_ascii_case(hostname)
        && record.record_type == "CNAME"
        && record
            .content
            .as_ref()
            .is_some_and(|content| content.trim_end_matches('.').eq_ignore_ascii_case(target))
}

impl CloudflareSync {
    pub(super) async fn publish(&self, hostname: &str, tunnel_id: &str) -> Result<()> {
        let tunnel = tunnel_uuid(tunnel_id)?;
        // Repeating a configuration write has the same effect as the original write.
        self.client()
            .replace_http_service(&self.config.account_id, tunnel, &self.config.proxy_service)
            .await
            .map_err(cloudflare_error)?;
        let records = self
            .client()
            .dns_records(&self.config.zone_id, Some(hostname))
            .await
            .map_err(cloudflare_error)?;
        let target = cloudflare_api::tunnel_dns_target(tunnel);
        match record_action(&records, hostname, &target)? {
            RecordAction::Keep => (),
            RecordAction::Replace(record_id) => {
                self.client()
                    .replace_tunnel_dns_record(&self.config.zone_id, record_id, hostname, tunnel)
                    .await
                    .map_err(cloudflare_error)?;
            }
            RecordAction::Create => {
                self.client()
                    .create_tunnel_dns_record(&self.config.zone_id, hostname, tunnel)
                    .await
                    .map_err(cloudflare_error)?;
            }
        }
        Ok(())
    }

    pub(super) async fn remove(&self, hostname: &str, tunnel_id: &str) -> Result<()> {
        let target = cloudflare_api::tunnel_dns_target(tunnel_uuid(tunnel_id)?);
        let records = self
            .client()
            .dns_records(&self.config.zone_id, Some(hostname))
            .await
            .map_err(cloudflare_error)?;
        for dns in records
            .iter()
            .filter(|dns| is_tunnel_record(dns, hostname, &target))
        {
            match self
                .client()
                .delete_dns_record(&self.config.zone_id, &dns.id)
                .await
            {
                Ok(()) | Err(cloudflare_api::Error::Rejected { status: 404, .. }) => (),
                Err(error) => return Err(cloudflare_error(error)),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "app.example.test";
    const TARGET: &str = "t1.cfargotunnel.com";

    fn record(id: &str, record_type: &str, content: &str, proxied: bool) -> DnsRecord {
        DnsRecord {
            id: id.into(),
            name: HOST.into(),
            record_type: record_type.into(),
            content: Some(content.into()),
            proxied: Some(proxied),
        }
    }

    #[test]
    fn publishing_keeps_replaces_or_creates_only_a_tunnel_cname() {
        let ours = record("r1", "CNAME", "T1.cfargotunnel.com.", true);
        let unproxied = record("r1", "CNAME", TARGET, false);
        let other_tunnel = record("r1", "CNAME", "t2.cfargotunnel.com", true);
        let other_provider = record("r1", "CNAME", "pages.example.net", true);
        let address = record("r2", "A", "192.0.2.1", true);
        let cases = [
            (vec![], Ok(RecordAction::Create)),
            (vec![ours], Ok(RecordAction::Keep)),
            (vec![unproxied], Ok(RecordAction::Replace("r1"))),
            (vec![other_tunnel], Ok(RecordAction::Replace("r1"))),
            (vec![other_provider], Err(Error::DnsRecordConflict)),
            (vec![address], Err(Error::DnsRecordConflict)),
        ];
        for (records, expected) in &cases {
            assert_eq!(
                &record_action(records, HOST, TARGET),
                expected,
                "{records:?}"
            );
        }
    }
}
