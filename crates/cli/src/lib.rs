//! Edge and Devkit commands, installation state, and runtime ownership.
#[cfg(unix)]
mod daemon;
mod runtime;
use clap::{Arg, ArgMatches, Command, value_parser};
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use waymark_interconnect::installation::Installation;

/// Default `WAYMARK_LOG` filter: connection, route and tunnel events of the Waymark crates.
const DEFAULT_LOG: &str =
    "warn,waymark_proxy=info,waymark_interconnect=info,waymark_docker=info,cloudflared=info";

pub async fn run(program: &'static str) -> ExitCode {
    let arguments = command(program).get_matches();
    let filter = std::env::var("WAYMARK_LOG").unwrap_or_else(|_| DEFAULT_LOG.into());
    let Ok(filter) = tracing_subscriber::EnvFilter::try_new(filter) else {
        eprintln!("WAYMARK_LOG is invalid");
        return ExitCode::FAILURE;
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let (operation, args) = arguments.subcommand().expect("required");
    let path = match state_path(
        program,
        args.get_one::<PathBuf>("state").map(PathBuf::as_path),
    ) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    #[cfg(unix)]
    if program == "devkit" && operation != "install" {
        return run_devkit(operation, args, &path).await;
    }
    if operation == "start" {
        return run_edge(args, &path).await;
    }
    run_install(args, &path).await
}

/// The command line for `program`: `install` for every client, plus its own commands.
fn command(program: &'static str) -> Command {
    let mut command = Command::new(program)
        .about("Waymark client")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(install_command(program));
    if program == "edge" {
        command = command.subcommand(edge_start_command(program));
    }
    #[cfg(unix)]
    if program == "devkit" {
        command = command
            .subcommand(devkit_start_command(program))
            .subcommand(devkit_proxy_command(program))
            .subcommand(
                Command::new("__daemon")
                    .hide(true)
                    .arg(state_argument(program)),
            );
    }
    command
}

fn install_command(program: &str) -> Command {
    Command::new("install")
        .about("Install this client through Core's approval page")
        .arg(
            Arg::new("core")
                .long("core")
                .required(true)
                .value_name("URL")
                .help("Core HTTPS origin"),
        )
        .arg(state_argument(program))
}

fn edge_start_command(program: &str) -> Command {
    Command::new("start")
        .about("Run Edge using its saved installation")
        .arg(state_argument(program))
        .arg(
            Arg::new("docker-socket")
                .long("docker-socket")
                .value_name("PATH")
                .default_value("/var/run/docker.sock")
                .value_parser(value_parser!(PathBuf)),
        )
}

#[cfg(unix)]
fn devkit_start_command(program: &str) -> Command {
    Command::new("start")
        .about("Run configured local processes through the shared Devkit daemon")
        .arg(state_argument(program))
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("FILE")
                .default_value("waymark.json")
                .value_parser(value_parser!(PathBuf)),
        )
}

#[cfg(unix)]
fn devkit_proxy_command(program: &str) -> Command {
    Command::new("proxy")
        .about("Expose an existing local HTTP service")
        .arg(state_argument(program))
        .arg(
            Arg::new("port")
                .long("port")
                .required(true)
                .value_parser(value_parser!(u16).range(1..)),
        )
        .arg(
            Arg::new("label")
                .long("label")
                .required(true)
                .value_name("LABEL"),
        )
        .arg(Arg::new("path").long("path").default_value("/"))
        .arg(
            Arg::new("authorization")
                .long("authorization")
                .default_value("public"),
        )
}

/// Run a Devkit command through the shared daemon, or run the daemon itself.
#[cfg(unix)]
async fn run_devkit(operation: &str, args: &ArgMatches, path: &Path) -> ExitCode {
    if operation == "__daemon" {
        return exit(daemon::run(path).await.map_err(Into::into));
    }
    let cancellation = CancellationToken::new();
    let work = async {
        match operation {
            "start" => {
                let config = args.get_one::<PathBuf>("config").expect("default");
                daemon::commands::start(path, config, cancellation.clone()).await
            }
            "proxy" => {
                daemon::commands::proxy(path, service_config(args), cancellation.clone()).await
            }
            _ => unreachable!(),
        }
        .map_err(Into::into)
    };
    run_until_shutdown(work, &cancellation).await
}

#[cfg(unix)]
fn service_config(args: &ArgMatches) -> daemon::config::ServiceConfig {
    daemon::config::ServiceConfig {
        label: args.get_one::<String>("label").expect("required").clone(),
        port: *args.get_one::<u16>("port").expect("required"),
        path: args.get_one::<String>("path").expect("default").clone(),
        authorization: args
            .get_one::<String>("authorization")
            .expect("default")
            .clone(),
    }
}

/// Run Edge with Docker discovery until it stops or a shutdown signal arrives.
async fn run_edge(args: &ArgMatches, path: &Path) -> ExitCode {
    let cancellation = CancellationToken::new();
    let work = runtime::start(
        path,
        args.get_one::<PathBuf>("docker-socket").expect("default"),
        cancellation.clone(),
    );
    run_until_shutdown(work, &cancellation).await
}

/// On a shutdown signal, cancel `work` and still wait for it to finish cleanly.
async fn run_until_shutdown(
    work: impl Future<Output = Result<(), Box<dyn std::error::Error>>>,
    cancellation: &CancellationToken,
) -> ExitCode {
    tokio::pin!(work);
    tokio::select! {
        result = &mut work => exit(result),
        _ = shutdown_signal() => {
            cancellation.cancel();
            exit(work.await)
        }
    }
}

/// Install the client; an interrupted installation resumes on the next run.
async fn run_install(args: &ArgMatches, path: &Path) -> ExitCode {
    let core = args.get_one::<String>("core").expect("required");
    tokio::select! {
        result = install(core, path) => match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        },
        _ = tokio::signal::ctrl_c() => {
            eprintln!("Installation interrupted. Run the same command to resume.");
            ExitCode::from(130)
        }
    }
}

async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminated =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminated.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

fn state_argument(program: &str) -> Arg {
    let help = format!(
        "Override $XDG_STATE_HOME/waymark/{program}.json \
         (default: ~/.local/state/waymark/{program}.json)"
    );
    Arg::new("state")
        .long("state")
        .value_name("FILE")
        .help(help)
        .value_parser(value_parser!(PathBuf))
}
fn exit(result: Result<(), Box<dyn std::error::Error>>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn state_path(program: &str, explicit: Option<&Path>) -> std::io::Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|path| path.join(".local/state"))
        })
        .ok_or_else(|| {
            std::io::Error::other("Cannot locate the state directory; use --state FILE")
        })?;
    let directory = base.join("waymark");
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&directory)?;
    Ok(directory.join(format!("{program}.json")))
}
async fn install(core: &str, path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut installation = Installation::open(core, path)?;
    if let Some(url) = installation.approval_url().await? {
        println!("Approve this installation: {url}");
        std::io::stdout().flush()?;
        loop {
            if installation.confirm().await? {
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    let access_token = installation.access_token().await?;
    println!(
        "Installed client {}. Credentials saved to {}",
        access_token.client_id,
        path.display()
    );
    Ok(())
}
