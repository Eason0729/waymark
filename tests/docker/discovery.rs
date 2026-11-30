use crate::support;
use http::StatusCode;
use http_body_util::BodyExt;
use serde_json::json;
use std::sync::{Arc, atomic::Ordering};
use support::{Engine, Fixture, container};

#[tokio::test]
async fn docker_can_require_a_newer_api_revision() {
    let engine = Arc::new(Engine::with_minimum_api("1.48"));
    engine.put(container("abc", "app", 1));
    let mut fixture = Fixture::start(engine).await;
    assert!(fixture.snapshot().await.is_empty());
    fixture.status("app.example.test", StatusCode::OK).await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn docker_inventory_registers_and_forwards_to_the_application() {
    let engine = Arc::new(Engine::default());
    engine.put(container("abc", "app", 1));
    engine.put(container("bcd", "second", 1));
    let mut fixture = Fixture::start(engine.clone()).await;
    assert!(fixture.snapshot().await.is_empty());
    fixture.status("app.example.test", StatusCode::OK).await;
    fixture.status("second.example.test", StatusCode::OK).await;
    assert_eq!(
        fixture
            .request("app.example.test")
            .await
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
        "application response"
    );
    assert_eq!(&engine.requests.lock().unwrap()[..2], ["subscribe", "list"]);
    assert_eq!(
        engine.since.lock().unwrap().as_deref(),
        Some("1793664000.000000000")
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn conflicting_authorization_disables_only_the_shared_label_and_recovers() {
    let engine = Arc::new(Engine::default());
    engine.put(container("abc", "shared", 1));
    engine.put(container("bcd", "independent", 1));
    let mut private = container("def", "shared", 1);
    private["Config"]["Labels"]["waymark.auth"] = json!("user");
    engine.put(private);
    let mut fixture = Fixture::start(engine.clone()).await;
    // The proxy, not Docker discovery, rejects the conflicting label.
    assert!(fixture.snapshot().await.is_empty());
    fixture
        .status("independent.example.test", StatusCode::OK)
        .await;
    assert_ne!(
        fixture.request("shared.example.test").await.status(),
        StatusCode::OK
    );
    engine.containers.lock().unwrap().remove("def");
    engine
        .event("def", "destroy", 1_800_000_000_000_000_000)
        .await;
    assert!(fixture.snapshot().await.is_empty());
    fixture.status("shared.example.test", StatusCode::OK).await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn invalid_labels_and_missing_addresses_have_diagnostics_and_never_publish() {
    let engine = Arc::new(Engine::default());
    let mut invalid = container("abc", "invalid", 1);
    invalid["Config"]["Labels"]["waymark.auth"] = json!("mcp:invalid");
    engine.put(invalid);
    let mut disconnected = container("def", "disconnected", 1);
    disconnected["NetworkSettings"]["Networks"] = json!({});
    engine.put(disconnected);
    engine.put(container("fed", "valid", 1));
    let mut fixture = Fixture::start(engine).await;
    assert_eq!(fixture.snapshot().await.len(), 2);
    fixture.status("valid.example.test", StatusCode::OK).await;
    assert_ne!(
        fixture.request("invalid.example.test").await.status(),
        StatusCode::OK
    );
    assert_ne!(
        fixture.request("disconnected.example.test").await.status(),
        StatusCode::OK
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn multiple_application_networks_work_without_configuration() {
    let engine = Arc::new(Engine::default());
    let mut value = container("abc", "app", 1);
    // This address sorts before the reachable listener and refuses connections.
    value["NetworkSettings"]["Networks"]["other"] = json!({"IPAddress":"127.0.0.0"});
    engine.put(value);
    let mut fixture = Fixture::start(engine).await;
    assert!(fixture.snapshot().await.is_empty());
    fixture.status("app.example.test", StatusCode::OK).await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn host_network_application_uses_loopback_without_configuration() {
    let engine = Arc::new(Engine::default());
    let mut value = container("abc", "app", 1);
    value["HostConfig"]["NetworkMode"] = json!("host");
    value["NetworkSettings"]["Networks"] = json!({});
    engine.put(value);
    let mut fixture = Fixture::start(engine).await;
    assert!(fixture.snapshot().await.is_empty());
    fixture.status("app.example.test", StatusCode::OK).await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn failed_list_invalidates_routing_and_a_fresh_subscription_recovers() {
    let engine = Arc::new(Engine::default());
    engine.put(container("abc", "app", 1));
    let mut fixture = Fixture::start(engine.clone()).await;
    fixture.snapshot().await;
    fixture.status("app.example.test", StatusCode::OK).await;
    engine.fail_list.store(true, Ordering::SeqCst);
    engine
        .event("abc", "update", 1_800_000_000_000_000_000)
        .await;
    let errors = fixture.snapshot().await;
    assert!(errors.iter().any(|d| d.container_id.is_none()));
    fixture
        .status("app.example.test", StatusCode::NOT_FOUND)
        .await;
    engine.fail_list.store(false, Ordering::SeqCst);
    fixture.status("app.example.test", StatusCode::OK).await;
    assert!(engine.subscriptions.load(Ordering::SeqCst) >= 2);
    fixture.shutdown().await;
}
