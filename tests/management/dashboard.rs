//! Browser fixture: real Core handlers and static build on an ephemeral test installation.
use crate::LoginParts;
use crate::cloudflare_support;
use crate::{AccountCommand, AccountCommands, AccountRequest};
use axum::routing::post;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    path::Path,
    time::{Duration, SystemTime},
};
use waymark::management::{
    Core, CoreConfig,
    authentication::{AuthenticationPolicy, EncryptionKey, Proof},
};
use waymark::protocol::{CallContext, Interconnect, Labels, Route};

async fn execute(core: &Core, session: &str, command: AccountCommand, password: &str) -> Value {
    let request = AccountRequest {
        proof: Some(Proof {
            password: password.into(),
            totp: None,
            recovery_code: None,
        }),
        command,
    };
    core.execute_account_command(session, request)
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
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();
    // The browser suite performs many users' logins through one loopback address.
    // Rate-limit windows and bursts have separate coverage in the rate_limit module's tests.
    let sso = waymark::rate_limit::Budget {
        amount: 1000,
        burst: 1000,
        window: std::time::Duration::from_secs(1),
    };
    let limiter = waymark::rate_limit::RateLimiter::new(waymark::rate_limit::RateLimitConfig {
        sso_global: sso,
        sso_ip: sso,
        ..Default::default()
    });
    let core = Core::in_memory_with_limiter(
        CoreConfig {
            zone: "waymark.test".into(),
            hostname: "login.waymark.test".into(),
        },
        limiter,
    )
    .await
    .unwrap();
    let password = core
        .initialize_authentication(
            EncryptionKey::new([37; 32]),
            AuthenticationPolicy::default(),
        )
        .await
        .unwrap()
        .unwrap()
        .password;
    let session = core
        .sign_in("admin", &password, None)
        .await
        .unwrap()
        .dashboard_token();
    let user_password = uuid::Uuid::new_v4().to_string();
    for (name, admin) in [("member", false), ("mfa-admin", true)] {
        let command = AccountCommand::EnrollUser {
            name: name.into(),
            password: user_password.clone(),
            admin,
        };
        execute(&core, &session, command, &password).await;
    }
    let mfa_session = core
        .sign_in("mfa-admin", &user_password, None)
        .await
        .unwrap()
        .dashboard_token();
    let enrollment = execute(
        &core,
        &mfa_session,
        AccountCommand::EnrollTotp { digits: 6 },
        &user_password,
    )
    .await;
    let secret = enrollment["secret"].as_str().unwrap();
    let command = AccountCommand::ConfirmTotp {
        enrollment_id: enrollment["id"].as_str().unwrap().into(),
        totp: totp(secret),
    };
    let codes = execute(&core, &mfa_session, command, &user_password).await;
    let approval = core.install().await.unwrap();
    let denial = core.install().await.unwrap();
    let forbidden = core.install().await.unwrap();
    let revoked = core.install().await.unwrap();
    let revoked_id = revoked.id.as_str();
    core.decide_installation(&session, revoked_id, true, Some("Retired workstation"))
        .await
        .unwrap();
    core.confirm_installation(revoked.installation_token.as_str())
        .await
        .unwrap();
    let administrator = core.current_user(&session).await.unwrap().id;
    core.revoke_installation(&administrator, revoked_id)
        .await
        .unwrap();
    let access_token = core
        .bootstrap_local("Core", Some(cloudflare_support::tunnel()))
        .await
        .unwrap();
    // A fake Cloudflare assigns other installations' tunnels and takes DNS work.
    let remote = cloudflare_support::Remote::start().await;
    core.start_cloudflare(cloudflare_support::config(), remote.client.clone())
        .await
        .unwrap();
    let context = CallContext::with_access_token(access_token.access_token);
    for label in ["retained", "running", "remove"] {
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
    let (activity, input) = tokio::sync::mpsc::channel(8);
    activity
        .send(Labels {
            labels: vec!["running".into()],
        })
        .await
        .unwrap();
    let mut interconnect = waymark::interconnect::in_process(core.clone());
    let request = context
        .request(tokio_stream::wrappers::ReceiverStream::new(input))
        .unwrap();
    let connection = tokio::spawn(async move { interconnect.connect(request).await });
    while !core
        .routes(&administrator)
        .await
        .unwrap()
        .iter()
        .any(|r| r.active)
    {
        tokio::task::yield_now().await;
    }
    let mut registrations = core.routes(&administrator).await.unwrap();
    // Browser tests read them in creation order: retained, running, remove.
    registrations.sort_by_key(|r| {
        ["retained", "running", "remove"]
            .map(|l| format!("{l}.waymark.test"))
            .iter()
            .position(|h| *h == r.hostname)
    });
    // An Edge that owns a domain and has never connected.
    let edge = core.install().await.unwrap();
    let edge_id = edge.id.as_str();
    core.decide_installation(&session, edge_id, true, Some("Build server"))
        .await
        .unwrap();
    let confirmation = core
        .confirm_installation(edge.installation_token.as_str())
        .await
        .unwrap()
        .unwrap();
    let refreshed = core
        .refresh_installation(confirmation.refresh_token.as_str(), "edge")
        .await
        .unwrap();
    let edge_context = CallContext::with_access_token(refreshed.access_token.as_str());
    core.add_route(
        edge_context
            .request(Route {
                label: "edge".into(),
            })
            .unwrap(),
    )
    .await
    .unwrap();
    let mut oauth = serde_json::Map::new();
    for name in [
        "approve",
        "deny",
        "retry",
        "missing-binding",
        "owner",
        "mobile",
    ] {
        let client_id = format!("https://client.example/{name}.json");
        let redirect_uri = "https://client.example/callback";
        let request = serde_json::from_value(json!({
            "client_id": client_id, "redirect_uri": redirect_uri,
            "resource": "https://running.waymark.test/api", "response_type": "code",
            "code_challenge": data_encoding::BASE64URL_NOPAD.encode(&[42;32]),
            "code_challenge_method": "S256", "scope": "mcp", "state": name,
        }))
        .unwrap();
        let metadata = serde_json::from_value(json!({
            "client_id": client_id, "client_name": format!("Example {name}"), "redirect_uris": [redirect_uri],
        })).unwrap();
        let consent = core.request_oauth_consent(request, metadata).await.unwrap();
        oauth.insert(
            name.into(),
            json!({"id":consent.id,"binding_token":consent.binding_token.as_str()}),
        );
    }
    let recent_route = {
        let core = core.clone();
        let activity = activity.clone();
        let administrator = administrator.clone();
        move || async move {
            report_route(&core, &activity, &administrator, true).await;
            report_route(&core, &activity, &administrator, false).await;
        }
    };
    let recent_installation = {
        let core = core.clone();
        move || async move {
            let mut api = waymark::interconnect::in_process(core);
            let input = tokio_stream::iter([Labels::default()]);
            api.connect(edge_context.request(input).unwrap())
                .await
                .unwrap();
        }
    };
    let api = waymark::management::http::router(core.clone())
        .route("/__test/recent-route", post(recent_route))
        .route("/__test/recent-installation", post(recent_installation));
    let router = waymark::management::http::frontend_from_directory(
        core.clone(),
        api,
        root.join("target/dashboard/dist"),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:18747")
        .await
        .unwrap();
    let path = root.join("target/dashboard/browser-fixture.json");
    let fixture = json!({
        "password": password.as_str(),
        "user_password": user_password,
        "totp_secret": secret,
        "recovery_code": codes["codes"][0]["code"],
        "admin_recovery_codes": codes["codes"].as_array().unwrap().iter()
            .map(|item| item["code"].as_str().unwrap()).collect::<Vec<_>>(),
        "approval": approval,
        "denial": denial,
        "forbidden": forbidden,
        "revoked_id": revoked_id,
        "registrations": registrations,
        "edge": {"id": edge_id, "hostname": "edge.waymark.test"},
        "oauth": oauth,
    });
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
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
    drop(activity);
    connection.abort();
    drop(remote);
    let _ = std::fs::remove_file(path);
    core.shutdown().await.unwrap();
}

async fn report_route(
    core: &Core,
    activity: &tokio::sync::mpsc::Sender<Labels>,
    admin: &str,
    active: bool,
) {
    let mut labels = vec!["running".into()];
    if active {
        labels.push("remove".into());
    }
    activity.send(Labels { labels }).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let routes = core.routes(admin).await.unwrap();
            if routes
                .iter()
                .any(|route| route.hostname == "remove.waymark.test" && route.active == active)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
