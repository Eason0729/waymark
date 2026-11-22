//! Core executable composition. Deployment settings live in environment variables.
mod config;
mod dashboard;
mod runtime;
use std::{io, process::ExitCode};
use tokio_util::sync::CancellationToken;
use waymark::program;

#[tokio::main]
async fn main() -> ExitCode {
    let arguments = config::command().get_matches();
    if arguments.subcommand_name() == Some("keygen") {
        let key = config::generate_key().map(|key| println!("{}", key.as_str()));
        return program::exit(key.map_err(Into::into));
    }
    let arguments = arguments.subcommand_matches("start").expect("required");
    if let Err(code) = program::init_logging(arguments.get_one::<String>("log").expect("default")) {
        return code;
    }
    let stop = CancellationToken::new();
    let work = async {
        let config = config::Config::from_args(arguments)?;
        let client = cloudflare_api::Cloudflare::new(&config.api_token).map_err(|_| {
            io::Error::other(
                "could not initialize Cloudflare API client; check WAYMARK_CLOUDFLARE_API_TOKEN",
            )
        })?;
        runtime::run(config, client, stop.clone(), runtime::connector).await?;
        Ok(())
    };
    program::run_until_shutdown(work, &stop).await
}
