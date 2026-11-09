//! Edge and Devkit commands, installation state, and runtime ownership.
#[cfg(unix)]
mod daemon;
mod runtime;
use clap::{Arg, Command, value_parser};
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use waymark_interconnect::installation::Installation;

pub async fn run(program: &'static str) -> std::process::ExitCode {
    let mut command = Command::new(program)
        .about("Waymark client")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("install")
                .about("Install this client through Core's approval page")
                .arg(
                    Arg::new("core")
                        .long("core")
                        .required(true)
                        .value_name("URL")
                        .help("Core HTTPS origin"),
                )
                .arg(state_argument(program)),
        );
    if program == "edge" {
        command = command.subcommand(
            Command::new("start")
                .about("Run Edge using its saved installation")
                .arg(state_argument(program))
                .arg(
                    Arg::new("docker-socket")
                        .long("docker-socket")
                        .value_name("PATH")
                        .default_value("/var/run/docker.sock")
                        .value_parser(value_parser!(PathBuf)),
                ),
        );
    }
    #[cfg(unix)]
    if program == "devkit" {
        command = command
            .subcommand(
                Command::new("start")
                    .about("Run configured local processes through the shared Devkit daemon")
                    .arg(state_argument(program))
                    .arg(
                        Arg::new("config")
                            .long("config")
                            .value_name("FILE")
                            .default_value("waymark.json")
                            .value_parser(value_parser!(PathBuf)),
                    ),
            )
            .subcommand(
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
                        Arg::new("hostname")
                            .long("hostname")
                            .required(true)
                            .value_name("HOSTNAME"),
                    )
                    .arg(Arg::new("path").long("path").default_value("/"))
                    .arg(
                        Arg::new("authorization")
                            .long("authorization")
                            .default_value("public"),
                    ),
            )
            .subcommand(
                Command::new("__daemon")
                    .hide(true)
                    .arg(state_argument(program)),
            );
    }
    let arguments = command.get_matches();
    let (operation, args) = arguments.subcommand().expect("required");

    let path = match state_path(
        program,
        args.get_one::<PathBuf>("state").map(PathBuf::as_path),
    ) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    #[cfg(unix)]
    if program == "devkit" && operation != "install" {
        if operation == "__daemon" {
            return exit(daemon::run(&path).await.map_err(Into::into));
        }
        let cancellation = tokio_util::sync::CancellationToken::new();
        let work = async {
            match operation {
                "start" => {
                    daemon::commands::start(
                        &path,
                        args.get_one::<PathBuf>("config").expect("default"),
                        cancellation.clone(),
                    )
                    .await
                }
                "proxy" => {
                    daemon::commands::proxy(
                        &path,
                        daemon::config::ServiceConfig {
                            hostname: args
                                .get_one::<String>("hostname")
                                .expect("required")
                                .clone(),
                            port: *args.get_one::<u16>("port").expect("required"),
                            path: args.get_one::<String>("path").expect("default").clone(),
                            authorization: args
                                .get_one::<String>("authorization")
                                .expect("default")
                                .clone(),
                        },
                        cancellation.clone(),
                    )
                    .await
                }
                _ => unreachable!(),
            }
            .map_err(Into::into)
        };
        tokio::pin!(work);
        return tokio::select! {
            result = &mut work => exit(result),
            _ = shutdown_signal() => { cancellation.cancel(); exit(work.await) },
        };
    }
    if operation == "start" {
        let cancellation = tokio_util::sync::CancellationToken::new();
        let work = runtime::start(
            &path,
            args.get_one::<PathBuf>("docker-socket").expect("default"),
            cancellation.clone(),
        );
        tokio::pin!(work);
        return tokio::select! {
            result = &mut work => exit(result),
            _ = shutdown_signal() => {
                cancellation.cancel();
                exit(work.await)
            }
        };
    }
    let core = args.get_one::<String>("core").expect("required");
    tokio::select! {
        result = install(core, &path) => match result {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => { eprintln!("{error}"); std::process::ExitCode::FAILURE }
        },
        _ = tokio::signal::ctrl_c() => {
            eprintln!("Installation interrupted. Run the same command to resume.");
            std::process::ExitCode::from(130)
        }
    }
}

async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminated =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { result = tokio::signal::ctrl_c() => result, _ = terminated.recv() => Ok(()) }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

fn state_argument(program: &str) -> Arg {
    Arg::new("state").long("state").value_name("FILE")
        .help(format!("Override $XDG_STATE_HOME/waymark/{program}.json (default: ~/.local/state/waymark/{program}.json)"))
        .value_parser(value_parser!(PathBuf))
}
fn exit(result: Result<(), Box<dyn std::error::Error>>) -> std::process::ExitCode {
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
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
    let credential = installation.credential().await?;
    println!(
        "Installed client {}. Credentials saved to {}",
        credential.client_id,
        path.display()
    );
    Ok(())
}
