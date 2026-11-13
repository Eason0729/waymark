#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
mod support;
use http::StatusCode;
use http_body_util::BodyExt;
use serde_json::json;
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use support::{Engine, Fixture, container};

#[tokio::test]
async fn adding_a_replica_preserves_an_existing_stream_and_removal_closes_it() {
    let engine = Arc::new(Engine::default());
    engine.put(container("abc", "app", 1));
    let mut fixture = Fixture::start(engine.clone()).await;
    fixture.snapshot().await;
    fixture.status("app.example.test", StatusCode::OK).await;
    let mut body = fixture
        .request_path("app.example.test", "/stream")
        .await
        .into_body();
    assert_eq!(
        body.frame().await.unwrap().unwrap().into_data().unwrap(),
        "ready"
    );
    engine.put(container("def", "app", fixture.port));
    engine
        .event("def", "start", 1_800_000_000_000_000_000)
        .await;
    fixture.snapshot().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), body.frame())
            .await
            .is_err()
    );
    engine.containers.lock().unwrap().remove("abc");
    engine.event("abc", "die", 1_800_000_000_000_000_000).await;
    let frame = tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .unwrap();
    assert!(frame.is_none() || frame.unwrap().is_err());
    fixture.status("app.example.test", StatusCode::OK).await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn an_event_during_initial_inspect_discards_the_stale_snapshot() {
    let engine = Arc::new(Engine::default());
    engine.put(container("abc", "app", 1));
    let (entered, release) = engine.pause_inspect();
    let mut fixture = Fixture::start(engine.clone()).await;
    tokio::time::timeout(Duration::from_secs(3), entered)
        .await
        .unwrap()
        .unwrap();
    engine.containers.lock().unwrap().remove("abc");
    engine.event("abc", "die", 1_800_000_000_000_000_000).await;
    release.send(()).unwrap();
    fixture.snapshot().await;
    assert_ne!(
        fixture.request("app.example.test").await.status(),
        StatusCode::OK
    );
    assert!(engine.lists.load(Ordering::SeqCst) >= 2);
    fixture.shutdown().await;
}

#[tokio::test]
async fn exec_and_healthcheck_events_keep_the_snapshot() {
    let engine = Arc::new(Engine::default());
    engine.put(container("abc", "app", 1));
    let (entered, release) = engine.pause_inspect();
    let mut fixture = Fixture::start(engine.clone()).await;
    tokio::time::timeout(Duration::from_secs(3), entered)
        .await
        .unwrap()
        .unwrap();
    let time = 1_800_000_000_000_000_000;
    // The action strings a Docker healthcheck emits for each probe.
    for action in [
        "exec_create: /bin/sh -c true",
        "exec_start: /bin/sh -c true",
        "exec_die",
        "health_status: healthy",
    ] {
        engine.event("abc", action, time).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    release.send(()).unwrap();
    fixture.snapshot().await;
    fixture.status("app.example.test", StatusCode::OK).await;
    assert_eq!(engine.lists.load(Ordering::SeqCst), 1);
    fixture.shutdown().await;
}

#[tokio::test]
async fn stopped_container_disappears_and_same_container_can_restart() {
    let engine = Arc::new(Engine::default());
    engine.put(container("abc", "app", 1));
    let mut fixture = Fixture::start(engine.clone()).await;
    fixture.snapshot().await;
    fixture.status("app.example.test", StatusCode::OK).await;
    engine.containers.lock().unwrap().get_mut("abc").unwrap()["State"]["Running"] = json!(false);
    engine.event("abc", "die", 1_793_664_001_000_000_000).await;
    fixture.snapshot().await;
    fixture
        .status("app.example.test", StatusCode::NOT_FOUND)
        .await;
    {
        let mut values = engine.containers.lock().unwrap();
        values.get_mut("abc").unwrap()["State"] =
            json!({"Running":true,"StartedAt":"2026-11-03T01:00:00Z"});
    }
    engine
        .event("abc", "start", 1_793_667_600_000_000_000)
        .await;
    fixture.snapshot().await;
    fixture.status("app.example.test", StatusCode::OK).await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn malformed_or_disconnected_events_end_observation_until_recovery() {
    let engine = Arc::new(Engine::default());
    engine.put(container("abc", "app", 1));
    let mut fixture = Fixture::start(engine.clone()).await;
    fixture.snapshot().await;
    fixture.status("app.example.test", StatusCode::OK).await;
    engine.unavailable.store(true, Ordering::SeqCst);
    engine.raw_event("{broken\n".into()).await;
    fixture.snapshot().await;
    fixture
        .status("app.example.test", StatusCode::NOT_FOUND)
        .await;
    engine.unavailable.store(false, Ordering::SeqCst);
    fixture.status("app.example.test", StatusCode::OK).await;
    engine.unavailable.store(true, Ordering::SeqCst);
    engine.disconnect();
    fixture
        .status("app.example.test", StatusCode::NOT_FOUND)
        .await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn aborting_discovery_invalidates_routes_without_waiting_for_docker() {
    let engine = Arc::new(Engine::default());
    engine.put(container("abc", "app", 1));
    let mut fixture = Fixture::start(engine).await;
    fixture.snapshot().await;
    fixture.status("app.example.test", StatusCode::OK).await;
    fixture.discovery.abort();
    fixture
        .status("app.example.test", StatusCode::NOT_FOUND)
        .await;
    // Restore a completed task so shared teardown can verify all other owners.
    let old = std::mem::replace(&mut fixture.discovery, tokio::spawn(async { Ok(()) }));
    assert!(old.await.unwrap_err().is_cancelled());
    fixture.shutdown().await;
}

#[tokio::test]
async fn an_oversized_event_invalidates_observation() {
    let engine = Arc::new(Engine::default());
    engine.put(container("abc", "app", 1));
    let mut fixture = Fixture::start(engine.clone()).await;
    fixture.snapshot().await;
    fixture.status("app.example.test", StatusCode::OK).await;
    engine.unavailable.store(true, Ordering::SeqCst);
    engine.raw_event("x".repeat(1024 * 1024 + 1)).await;
    let diagnostics = fixture.snapshot().await;
    assert!(diagnostics.iter().any(|d| d.message.contains("size limit")));
    fixture
        .status("app.example.test", StatusCode::NOT_FOUND)
        .await;
    fixture.shutdown().await;
}
