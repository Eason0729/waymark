#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
mod provider_support;
use provider_support::*;
use std::time::Duration;
use waymark_protocol::{CallContext, Interconnect, Route};
async fn wait(remote: &Remote, exists: bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !remote.state.lock().await.dns.is_empty() == exists {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
async fn wait_for_record(remote: &Remote, hostname: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if remote
                .state
                .lock()
                .await
                .dns
                .iter()
                .any(|dns| dns["name"] == hostname)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn lost_dns_reply_retries_without_duplicate_records_and_deletion_keeps_tunnel() {
    let remote = Remote::start().await;
    remote.state.lock().await.lose_dns_reply = true;
    let core = management(None).await;
    let password = core
        .initialize_authentication(
            waymark_management::authentication::EncryptionKey::new([11; 32]),
            waymark_management::authentication::AuthenticationPolicy::default(),
        )
        .await
        .unwrap()
        .unwrap()
        .password;
    let session = core
        .sign_in("admin", &password, None)
        .await
        .unwrap()
        .dashboard_token
        .unwrap();
    let admin = core.current_user(&session).await.unwrap().id;
    let access_token = core.bootstrap_local("test", Some(tunnel())).await.unwrap();
    let context = CallContext::with_access_token(access_token.access_token);
    core.start_provider(config(), remote.client.clone())
        .await
        .unwrap();
    let request = Route {
        label: "app".into(),
    };
    core.add_route(context.request(request.clone()).unwrap())
        .await
        .unwrap();
    wait(&remote, true).await;
    core.add_route(context.request(request).unwrap())
        .await
        .unwrap();
    let id = core.registrations(&admin).await.unwrap()[0].id.clone();
    // The durable delete waits behind the uncertain provider reply and then cleans DNS.
    core.delete_registration(&admin, &id).await.unwrap();
    wait(&remote, false).await;
    let state = remote.state.lock().await;
    assert_eq!(state.dns_creates, 1);
    assert_eq!(state.tunnel_deletes, 0);
    drop(state);
    core.shutdown().await.unwrap();
}
#[tokio::test]
async fn a_slow_provider_call_does_not_delay_route_reads() {
    let remote = Remote::start().await;
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    remote.state.lock().await.hold_dns_create = Some(gate.clone());
    let core = management(None).await;
    let password = core
        .initialize_authentication(
            waymark_management::authentication::EncryptionKey::new([11; 32]),
            waymark_management::authentication::AuthenticationPolicy::default(),
        )
        .await
        .unwrap()
        .unwrap()
        .password;
    let session = core
        .sign_in("admin", &password, None)
        .await
        .unwrap()
        .dashboard_token
        .unwrap();
    let admin = core.current_user(&session).await.unwrap().id;
    let access_token = core.bootstrap_local("test", Some(tunnel())).await.unwrap();
    let context = CallContext::with_access_token(access_token.access_token);
    core.start_provider(config(), remote.client.clone())
        .await
        .unwrap();
    core.add_route(
        context
            .request(Route {
                label: "app".into(),
            })
            .unwrap(),
    )
    .await
    .unwrap();
    // The record exists once Cloudflare received the create, whose reply is held.
    wait(&remote, true).await;
    let routes = tokio::time::timeout(Duration::from_secs(2), core.registrations(&admin))
        .await
        .expect("route reads do not wait for Cloudflare")
        .unwrap();
    assert_eq!(routes.len(), 1);
    gate.add_permits(1);
    core.shutdown().await.unwrap();
}
#[tokio::test]
async fn a_failing_hostname_does_not_hold_back_other_dns_work() {
    let remote = Remote::start().await;
    remote
        .state
        .lock()
        .await
        .unavailable_hostnames
        .push("app.example.test".into());
    let core = management(None).await;
    let access_token = core.bootstrap_local("test", Some(tunnel())).await.unwrap();
    let context = CallContext::with_access_token(access_token.access_token);
    core.start_provider(config(), remote.client.clone())
        .await
        .unwrap();
    for label in ["app", "other"] {
        core.add_route(
            context
                .request(Route {
                    label: label.into(),
                })
                .unwrap(),
        )
        .await
        .unwrap();
    }
    wait_for_record(&remote, "other.example.test").await;
    core.shutdown().await.unwrap();
}
#[tokio::test]
async fn publishing_keeps_a_record_that_is_not_a_cname() {
    let remote = Remote::start().await;
    let address = serde_json::json!({
        "id": "0123456789abcdef0123456789abcdef",
        "name": "app.example.test",
        "type": "A",
        "content": "192.0.2.1",
        "proxied": false,
        "ttl": 1,
    });
    remote.state.lock().await.dns.push(address.clone());
    let core = management(None).await;
    let access_token = core.bootstrap_local("test", Some(tunnel())).await.unwrap();
    let context = CallContext::with_access_token(access_token.access_token);
    core.start_provider(config(), remote.client.clone())
        .await
        .unwrap();
    for label in ["app", "other"] {
        core.add_route(
            context
                .request(Route {
                    label: label.into(),
                })
                .unwrap(),
        )
        .await
        .unwrap();
    }
    wait_for_record(&remote, "other.example.test").await;
    let state = remote.state.lock().await;
    let app: Vec<_> = state
        .dns
        .iter()
        .filter(|dns| dns["name"] == "app.example.test")
        .collect();
    assert_eq!(app, [&address]);
    assert_eq!(state.dns_updates, 0);
    drop(state);
    core.shutdown().await.unwrap();
}
#[tokio::test]
async fn tunnel_creation_recovers_a_lost_reply_and_survives_restart() {
    let remote = Remote::start().await;
    remote.state.lock().await.lose_tunnel_reply = true;
    let dir = scratch();
    let path = dir.path().join("core.db");
    let core = management(Some(&path)).await;
    let access_token = core.bootstrap_local("test", None).await.unwrap();
    let context = CallContext::with_access_token(access_token.access_token);
    core.start_provider(config(), remote.client.clone())
        .await
        .unwrap();
    assert_eq!(
        core.get_tunnel(context.request(()).unwrap())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    let (a, b) = tokio::join!(
        core.get_tunnel(context.request(()).unwrap()),
        core.get_tunnel(context.request(()).unwrap())
    );
    let tunnel = a.unwrap().into_inner();
    assert_eq!(tunnel, b.unwrap().into_inner());
    assert_eq!(remote.state.lock().await.tunnel_creates, 1);
    core.shutdown().await.unwrap();
    drop(core);
    let restarted = management(Some(&path)).await;
    assert_eq!(
        restarted
            .get_tunnel(context.request(()).unwrap())
            .await
            .unwrap()
            .into_inner(),
        tunnel
    );
    restarted.shutdown().await.unwrap();
}
