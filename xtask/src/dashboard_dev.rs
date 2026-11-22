//! Dashboard development backend: the management API on an in-memory Core with seeded data.
//! `just dashboard-dev` starts it behind the Vite dev server, which rewrites Host and Origin.
use std::net::SocketAddr;
use waymark::management::{
    AssignedTunnel, Core, CoreConfig,
    authentication::{AuthenticationPolicy, EncryptionKey},
};
use waymark::protocol::{CallContext, Interconnect, Labels, Route};

/// Keep in sync with `dashboard/vite.config.ts`.
const LISTEN: &str = "127.0.0.1:18748";
const ZONE: &str = "waymark.test";
const HOSTNAME: &str = "login.waymark.test";
const PASSWORD: &str = "development-password";

pub(crate) async fn run() -> Result<(), super::Error> {
    // Development signs in repeatedly from one address.
    let budget = waymark::rate_limit::Budget {
        amount: 1000,
        burst: 1000,
        window: std::time::Duration::from_secs(1),
    };
    let limiter = waymark::rate_limit::RateLimiter::new(waymark::rate_limit::RateLimitConfig {
        sso_global: budget,
        sso_ip: budget,
        ..Default::default()
    });
    let config = CoreConfig {
        zone: ZONE.into(),
        hostname: HOSTNAME.into(),
    };
    let core = Core::in_memory_with_limiter(config, limiter).await?;
    let initial = core
        .initialize_authentication(EncryptionKey::new([7; 32]), AuthenticationPolicy::default())
        .await?
        .ok_or("authentication already initialized")?
        .password;
    let waymark::management::authentication::BrowserLogin::Session {
        dashboard_token: session,
        ..
    } = core.sign_in("admin", &initial, None).await?
    else {
        return Err("admin sign-in requires a second factor".into());
    };
    for (name, admin) in [("dev-admin", true), ("dev-member", false)] {
        core.enroll_user(&session, name, PASSWORD, admin).await?;
    }

    let pending = core.install().await?;
    for name in ["Home server", "Work laptop"] {
        let installation = core.install().await?;
        core.decide_installation(&session, &installation.id, true, Some(name))
            .await?;
    }

    let access_token = core
        .bootstrap_local(
            "Core",
            Some(AssignedTunnel {
                id: "development-tunnel".into(),
                token: "connector".into(),
            }),
        )
        .await?;
    let context = CallContext::with_access_token(access_token.access_token);
    for label in ["grafana", "jellyfin", "wiki"] {
        core.add_route(context.request(Route {
            label: label.into(),
        })?)
        .await?;
    }
    // An open activity stream keeps these labels active until shutdown.
    let (activity, input) = tokio::sync::mpsc::channel(8);
    activity
        .send(Labels {
            labels: vec!["grafana".into(), "jellyfin".into()],
        })
        .await?;
    let mut interconnect = waymark::interconnect::in_process(core.clone());
    let request = context.request(tokio_stream::wrappers::ReceiverStream::new(input))?;
    let interconnect_task = tokio::spawn(async move { interconnect.connect(request).await });

    let router = waymark::management::http::router(core.clone());
    let listener = tokio::net::TcpListener::bind(LISTEN).await?;
    let pending_id = &pending.id;
    println!("Waymark dashboard backend on http://{LISTEN} as {HOSTNAME}");
    println!("  dev-admin  / {PASSWORD}");
    println!("  dev-member / {PASSWORD}");
    println!("  admin      / {}", initial.as_str());
    println!("  pending installation: /approve?id={pending_id}");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    drop(activity);
    interconnect_task.abort();
    core.shutdown().await?;
    Ok(())
}
