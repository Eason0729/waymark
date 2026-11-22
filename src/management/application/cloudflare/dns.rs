//! Compatible DNS writes are recognized by exact hostname and tunnel target.
use cloudflare_api::DnsRecord;
use uuid::Uuid;

use super::*;

fn matches(record: &DnsRecord, hostname: &str, tunnel: &str) -> bool {
    record.name.eq_ignore_ascii_case(hostname)
        && record.record_type == "CNAME"
        && record.content.as_ref().is_some_and(|content| {
            content
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&format!("{tunnel}.cfargotunnel.com"))
        })
}

impl CloudflareSync {
    pub(super) async fn publish(
        &self,
        hostname: &str,
        tunnel_id: &str,
    ) -> Result<(), OperationError> {
        let tunnel = Uuid::parse_str(tunnel_id)
            .map_err(|_| error(ErrorCode::FailedPrecondition, "tunnel_id_invalid"))?;
        // Repeating a configuration write has the same effect as the original write.
        self.client
            .replace_http_service(&self.config.account_id, tunnel, &self.config.proxy_service)
            .await
            .map_err(cloudflare_error)?;
        let records = self
            .client
            .dns_records(&self.config.zone_id, Some(hostname))
            .await
            .map_err(cloudflare_error)?;
        // Waymark only writes CNAME records; any other record at the hostname is not its own.
        match records.iter().find(|dns| dns.record_type == "CNAME") {
            Some(dns) if matches(dns, hostname, tunnel_id) && dns.proxied == Some(true) => Ok(()),
            Some(dns) => {
                self.client
                    .replace_tunnel_dns_record(&self.config.zone_id, &dns.id, hostname, tunnel)
                    .await
                    .map_err(cloudflare_error)?;
                Ok(())
            }
            None if records.is_empty() => {
                self.client
                    .create_tunnel_dns_record(&self.config.zone_id, hostname, tunnel)
                    .await
                    .map_err(cloudflare_error)?;
                Ok(())
            }
            None => Err(error(ErrorCode::FailedPrecondition, "dns_record_conflict")),
        }
    }

    pub(super) async fn remove(
        &self,
        hostname: &str,
        tunnel_id: &str,
    ) -> Result<(), OperationError> {
        let records = self
            .client
            .dns_records(&self.config.zone_id, Some(hostname))
            .await
            .map_err(cloudflare_error)?;
        for dns in records
            .iter()
            .filter(|dns| matches(dns, hostname, tunnel_id))
        {
            match self
                .client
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
