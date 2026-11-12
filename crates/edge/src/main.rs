//! Edge: a Docker proxy connected to Core through Interconnect.
mod runtime;
use clap::{Parser, Subcommand};
use std::{path::PathBuf, process::ExitCode};
use tokio_util::sync::CancellationToken;
use waymark_interconnect::installation;

#[derive(Parser)]
#[command(
    name = "edge",
    about = "Waymark Edge: a Docker proxy connected to Core"
)]
#[command(arg_required_else_help = true)]
struct Arguments {
    /// Persistent directory holding edge.json
    #[cfg_attr(
        feature = "development",
        doc = "(default: <workspace>/target/waymark/edge)"
    )]
    #[arg(
        long,
        global = true,
        env = "WAYMARK_STATE_DIR",
        hide_env_values = true,
        value_name = "DIR"
    )]
    state_dir: Option<PathBuf>,
    /// Tracing filter
    #[arg(
        long,
        global = true,
        env = "WAYMARK_LOG",
        hide_env_values = true,
        default_value = "warn,waymark_proxy=info,waymark_interconnect=info,waymark_docker=info,cloudflared=info"
    )]
    log: String,
    #[command(subcommand)]
    operation: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Install this client through Core's approval page
    Install {
        /// Core HTTPS origin
        #[arg(long, value_name = "URL")]
        core: String,
    },
    /// Run Docker discovery, the proxy and the assigned Cloudflare tunnel
    Start {
        /// Docker socket
        #[arg(
            long,
            env = "WAYMARK_DOCKER_SOCKET",
            hide_env_values = true,
            value_name = "PATH",
            default_value = "/var/run/docker.sock"
        )]
        docker_socket: PathBuf,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let arguments = Arguments::parse();
    if let Err(code) = installation::init_logging(&arguments.log) {
        return code;
    }
    let Some(directory) = arguments.state_dir.or_else(development_state_dir) else {
        eprintln!("set WAYMARK_STATE_DIR to locate persistent state");
        return ExitCode::FAILURE;
    };
    let path = match installation::state_file("edge", &directory) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    match arguments.operation {
        Operation::Install { core } => installation::install(&core, &path).await,
        Operation::Start { docker_socket } => {
            let cancellation = CancellationToken::new();
            let work = runtime::start(&path, &docker_socket, cancellation.clone());
            installation::run_until_shutdown(work, &cancellation).await
        }
    }
}

/// Development builds keep state in the workspace's build directory.
fn development_state_dir() -> Option<PathBuf> {
    #[cfg(feature = "development")]
    return installation::development_state_dir(env!("CARGO_MANIFEST_DIR"), "edge");
    #[cfg(not(feature = "development"))]
    None
}
