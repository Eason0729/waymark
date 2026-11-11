#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
mod provider_support;
use provider_support::*;
use std::time::Duration;
use waymark_protocol::{AddRouteRequest, CallContext, Interconnect};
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
    let request = AddRouteRequest {
        hostname: "app.example.test".into(),
        paths: vec!["/".into()],
    };
    let route = core
        .add_route(context.request(request.clone()).unwrap())
        .await
        .unwrap()
        .into_inner();
    wait(&remote, true).await;
    assert_eq!(
        core.add_route(context.request(request).unwrap())
            .await
            .unwrap()
            .into_inner()
            .id,
        route.id
    );
    // The durable delete waits behind the uncertain provider reply and then cleans DNS.
    core.delete_registration(&admin, &route.id).await.unwrap();
    wait(&remote, false).await;
    let state = remote.state.lock().await;
    assert_eq!(state.dns_creates, 1);
    assert_eq!(state.tunnel_deletes, 0);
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
