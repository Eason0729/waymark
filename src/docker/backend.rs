use crate::docker::observation::Container;
use crate::proxy::{BackendConnector, BackendIo, BackendRef};
use futures_util::future::BoxFuture;
use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::net::TcpStream;

/// Core and Edge run in the Docker host's network namespace. Application
/// containers keep their existing networks and do not need published host ports.
pub(crate) fn addresses(container: &Container, port: u16) -> Result<Vec<SocketAddr>, &'static str> {
    if container.host_config.network_mode == "host" {
        return Ok(vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        ]);
    }
    let mut addresses = BTreeSet::new();
    for endpoint in container.network_settings.networks.values() {
        for value in [&endpoint.ip_address, &endpoint.global_ipv6_address] {
            if value.is_empty() {
                continue;
            }
            let ip: IpAddr = value
                .parse()
                .map_err(|_| "invalid Docker network address")?;
            if ip.is_unspecified() || ip.is_multicast() {
                return Err("invalid Docker network address");
            }
            addresses.insert(SocketAddr::new(ip, port));
        }
    }
    if addresses.is_empty() {
        return Err("container has no Docker network address");
    }
    // Stable ordering keeps connectors unchanged across repeated inspections.
    // IPv4 precedes IPv6; every reported address remains available as a fallback.
    Ok(addresses.into_iter().collect())
}

pub(crate) fn connector(addresses: Vec<SocketAddr>) -> BackendRef {
    BackendRef::new(DockerBackend { addresses })
}

struct DockerBackend {
    addresses: Vec<SocketAddr>,
}

impl BackendConnector for DockerBackend {
    fn open(&self) -> BoxFuture<'_, io::Result<Box<dyn BackendIo>>> {
        Box::pin(async move {
            let mut failure =
                io::Error::new(io::ErrorKind::AddrNotAvailable, "no Docker backend address");
            for address in &self.addresses {
                match connect(address).await {
                    Ok(stream) => return Ok(Box::new(stream) as Box<dyn BackendIo>),
                    Err(error) => failure = error,
                }
            }
            // Address fallback only opens a connection; application requests are
            // never sent more than once by this connector.
            Err(failure)
        })
    }
}

/// Connect to one backend address, giving up after two seconds.
async fn connect(address: &SocketAddr) -> io::Result<TcpStream> {
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(address))
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Docker backend connection timed out",
            ))
        });
    tracing::debug!(
        %address,
        elapsed_ms = started.elapsed().as_millis() as u64,
        ok = result.is_ok(),
        "Opened Docker backend connection"
    );
    result
}

#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn container(mode: &str, networks: serde_json::Value) -> Container {
        serde_json::from_value(json!({
            "Id":"abc", "State":{"Running":true,"StartedAt":"2026-11-03T00:00:00Z"},
            "Config":{"Labels":null}, "HostConfig":{"NetworkMode":mode},
            "NetworkSettings":{"Networks":networks}
        }))
        .unwrap()
    }

    #[test]
    fn host_network_uses_loopback_and_network_addresses_are_sorted_and_deduplicated() {
        let host = container("host", json!({}));
        assert_eq!(
            addresses(&host, 80).unwrap(),
            ["127.0.0.1:80".parse().unwrap(), "[::1]:80".parse().unwrap()]
        );
        let bridge = container(
            "bridge",
            json!({
                "second":{"IPAddress":"172.20.0.2","GlobalIPv6Address":"fd00::2"},
                "first":{"IPAddress":"172.19.0.2","GlobalIPv6Address":"fd00::2"}
            }),
        );
        assert_eq!(
            addresses(&bridge, 80).unwrap(),
            [
                "172.19.0.2:80".parse().unwrap(),
                "172.20.0.2:80".parse().unwrap(),
                "[fd00::2]:80".parse().unwrap()
            ]
        );
        assert!(addresses(&container("none", json!({})), 80).is_err());
    }

    #[tokio::test]
    async fn failed_connection_falls_back_before_sending_any_application_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let unavailable = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unavailable_address = unavailable.local_addr().unwrap();
        drop(unavailable);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ping");
            stream.write_all(b"pong").await.unwrap();
        });
        let backend = DockerBackend {
            addresses: vec![unavailable_address, address],
        };
        let mut stream = backend.open().await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut bytes = [0; 4];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"pong");
        server.await.unwrap();
    }
}
