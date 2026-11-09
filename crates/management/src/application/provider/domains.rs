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

impl Provider {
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
            .map_err(provider_error)?;
        let records = self
            .client
            .dns_records(&self.config.zone_id, Some(hostname))
            .await
            .map_err(provider_error)?;
        match records.first() {
            Some(dns) if matches(dns, hostname, tunnel_id) && dns.proxied == Some(true) => Ok(()),
            Some(dns) => {
                self.client
                    .replace_tunnel_dns_record(&self.config.zone_id, &dns.id, hostname, tunnel)
                    .await
                    .map_err(provider_error)?;
                Ok(())
            }
            None => {
                self.client
                    .create_tunnel_dns_record(&self.config.zone_id, hostname, tunnel)
                    .await
                    .map_err(provider_error)?;
                Ok(())
            }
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
            .map_err(provider_error)?;
        for dns in records
            .iter()
            .filter(|dns| matches(dns, hostname, tunnel_id))
        {
            self.client
                .delete_dns_record(&self.config.zone_id, &dns.id)
                .await
                .map_err(provider_error)?;
        }
        Ok(())
    }
}
