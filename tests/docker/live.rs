use std::time::Duration;
use tokio_util::sync::CancellationToken;
use waymark::docker::{DockerConfig, DockerSource};
use waymark::management::{Core, CoreConfig, CoreOptions, authentication::EncryptionKey};
use waymark::proxy::ProxyRunner;

/// Read-only smoke test. Never creates, updates, or removes Docker resources.
#[tokio::test]
#[ignore = "requires a local Docker Engine Unix socket"]
async fn reads_a_complete_inventory_from_the_local_engine() {
    let (management, _) = Core::start(CoreOptions::new(
        CoreConfig {
            zone: "example.test".into(),
            hostname: "login.example.test".into(),
        },
        EncryptionKey::new([0; 32]),
    ))
    .await
    .unwrap();
    let access_token = management.bootstrap_local("live read", None).await.unwrap();
    let (_client, _proxy, applications) = ProxyRunner::new(
        management.in_process_client(access_token),
        management.rate_limiter(),
        waymark::proxy::ProxyConfig {
            management_hostname: "login.example.test".into(),
        },
    )
    .unwrap();
    let source = DockerSource::new(DockerConfig::default()).unwrap();
    let mut diagnostics = source.diagnostics();
    let stop = CancellationToken::new();
    let discovery = tokio::spawn(source.run(applications, stop.clone()));
    tokio::time::timeout(Duration::from_secs(30), diagnostics.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(
        diagnostics
            .borrow()
            .iter()
            .all(|d| d.container_id.is_some()),
        "{:?}",
        *diagnostics.borrow()
    );
    stop.cancel();
    discovery.await.unwrap().unwrap();
    management.shutdown().await.unwrap();
}
