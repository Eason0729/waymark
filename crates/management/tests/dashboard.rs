//! Browser fixture: real Core handlers and static build on an ephemeral test installation.
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use std::{net::SocketAddr, path::Path, time::SystemTime};
use waymark_management::{
    Core, CoreConfig,
    authentication::{AccountOperation, AuthenticationConfig},
};
use waymark_protocol::{
    AddRouteRequest, CallContext, ClientEvent, Interconnect, Open, Tunnel, client_event,
};

async fn mutate(core: &Core, session: &str, operation: AccountOperation, body: Value) -> Value {
    core.mutate_account(session, operation, serde_json::from_value(body).unwrap())
        .await
        .unwrap()
}

fn totp(secret: &str) -> String {
    let key = data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .unwrap();
    let at = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&key).unwrap();
    mac.update(&(at / 30 - 1).to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[19] & 15) as usize;
    let n = u32::from_be_bytes(hash[offset..offset + 4].try_into().unwrap()) & 0x7fffffff;
    format!("{:06}", n % 1_000_000)
}

#[tokio::test]
#[ignore = "started and stopped by the dashboard browser tests"]
async fn serve_dashboard() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let core = Core::in_memory(CoreConfig {
        zone: "waymark.test".into(),
        hostname: "login.waymark.test".into(),
    })
    .await
    .unwrap();
    let password = core
        .initialize_authentication(AuthenticationConfig::new([37; 32]))
        .await
        .unwrap()
        .unwrap()
        .password;
    let session = core
        .sign_in("admin", &password, None)
        .await
        .unwrap()
        .session_token
        .unwrap();
    let user_password = uuid::Uuid::new_v4().to_string();
    for (name, admin) in [("member", false), ("mfa-admin", true)] {
        mutate(&core, &session, AccountOperation::Create, json!({"request_id":format!("create-{name}"),"name":name,"password":user_password,"admin":admin,"proof":{"password":password.as_str()}})).await;
    }
    let mfa_session = core
        .sign_in("mfa-admin", &user_password, None)
        .await
        .unwrap()
        .session_token
        .unwrap();
    let enrollment = mutate(
        &core,
        &mfa_session,
        AccountOperation::BeginTotp,
        json!({"request_id":"enroll","proof":{"password":user_password}}),
    )
    .await;
    let secret = enrollment["secret"].as_str().unwrap();
    let codes = mutate(
        &core,
        &mfa_session,
        AccountOperation::ConfirmTotp(enrollment["id"].as_str().unwrap().into()),
        json!({"request_id":"confirm","totp":totp(secret),"proof":{"password":user_password}}),
    )
    .await;
    let approval = core.install().await.unwrap();
    let denial = core.install().await.unwrap();
    let forbidden = core.install().await.unwrap();
    let revoked = core.install().await.unwrap();
    let revoked_id = revoked["id"].as_str().unwrap();
    core.decide_installation(
        &session,
        revoked_id,
        true,
        Some("Retired workstation"),
        "approve-retired",
    )
    .await
    .unwrap();
    core.confirm_installation(revoked["installation_token"].as_str().unwrap())
        .await
        .unwrap();
    let administrator = core.current_user(&session).await.unwrap().id;
    core.revoke_installation(&administrator, revoked_id)
        .await
        .unwrap();
    for number in 0..26 {
        let installation = core.install().await.unwrap();
        core.decide_installation(
            &session,
            installation["id"].as_str().unwrap(),
            true,
            Some(&format!("Development machine {:02}", number + 1)),
            &format!("approve-{number}"),
        )
        .await
        .unwrap();
    }
    let credential = core
        .bootstrap_local(
            "Core",
            Some(Tunnel {
                id: "test-tunnel".into(),
                token: "connector".into(),
            }),
        )
        .await
        .unwrap();
    let context = CallContext::with_credential(credential.access_token);
    let mut registrations = Vec::new();
    for hostname in [
        "retained.waymark.test",
        "running.waymark.test",
        "remove.waymark.test",
    ] {
        registrations.push(
            core.add_route(
                context
                    .request(AddRouteRequest {
                        hostname: hostname.into(),
                        paths: vec!["/".into(), "/api".into()],
                    })
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_inner(),
        );
    }
    let (activity, input) = tokio::sync::mpsc::channel(8);
    activity
        .send(ClientEvent {
            event: Some(client_event::Event::Open(Open {
                active_ids: vec![registrations[1].id.clone()],
            })),
        })
        .await
        .unwrap();
    let mut interconnect = waymark_interconnect::in_process(core.clone());
    let connection = interconnect
        .connect(
            context
                .request(tokio_stream::wrappers::ReceiverStream::new(input))
                .unwrap(),
        )
        .await
        .unwrap();
    let api = waymark_management::http::router(core.clone());
    let router = waymark_management::http::frontend_from_directory(
        core.clone(),
        api,
        root.join("target/dashboard/dist"),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:18747")
        .await
        .unwrap();
    let path = root.join("target/dashboard/browser-fixture.json");
    let fixture = json!({"password":password.as_str(),"user_password":user_password,"totp_secret":secret,"recovery_code":codes["codes"][0]["code"],"approval":approval,"denial":denial,"forbidden":forbidden,"revoked_id":revoked_id,"registrations":registrations});
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path).unwrap();
    file.write_all(&serde_json::to_vec(&fixture).unwrap())
        .unwrap();
    drop(file);
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .unwrap();
    drop((connection, activity));
    let _ = std::fs::remove_file(path);
    core.shutdown().await.unwrap();
}
