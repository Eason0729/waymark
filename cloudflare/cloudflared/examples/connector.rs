use cloudflared::{Connector, ConnectorConfig};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ConnectorConfig {
        token: std::env::var("CLOUDFLARED_TOKEN")?,
        service: std::env::var("WAYMARK_LOCAL_SERVICE")?,
    };
    let cancel = CancellationToken::new();
    let mut connector = Connector::start(config, &cancel)?;
    let mut events = connector.subscribe();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            result = connector.wait() => return result.map_err(Into::into),
            changed = events.changed() => {
                if changed.is_err() { break; }
                eprintln!("{:?}", *events.borrow_and_update());
            }
        }
    }
    connector.shutdown().await?;
    Ok(())
}
