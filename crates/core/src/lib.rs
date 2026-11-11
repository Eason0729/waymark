//! Core executable composition. Deployment settings live in environment variables.
mod config;
mod dashboard;
mod runtime;
use std::io;

pub async fn run() -> io::Result<()> {
    let arguments = config::command().get_matches();
    if arguments.subcommand_name() == Some("keygen") {
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(bytes.as_mut())
            .map_err(|_| io::Error::other("could not generate encryption key"))?;
        println!("{}", data_encoding::BASE64.encode(bytes.as_ref()));
        return Ok(());
    }
    let arguments = arguments.subcommand_matches("start").expect("required");
    let filter = tracing_subscriber::EnvFilter::try_new(
        arguments.get_one::<String>("log").expect("default"),
    )
    .map_err(|_| io::Error::other("WAYMARK_LOG is invalid"))?;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_ansi(false)
        .init();
    let config = config::Config::from_args(arguments)?;
    let client = cloudflare_api::Cloudflare::new(&config.api_token).map_err(|_| {
        io::Error::other(
            "could not initialize Cloudflare API client; check WAYMARK_CLOUDFLARE_API_TOKEN",
        )
    })?;
    let stop = tokio_util::sync::CancellationToken::new();
    let work = runtime::start(config, client, stop.clone(), runtime::connector);
    tokio::pin!(work);
    tokio::select! {
        result = &mut work => result,
        _ = signal() => { stop.cancel(); work.await },
    }
}
async fn signal() -> io::Result<()> {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! { result=tokio::signal::ctrl_c()=>result, _=term.recv()=>Ok(()) }
}
