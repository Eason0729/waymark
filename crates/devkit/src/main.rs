//! Devkit: a proxy for local processes, shared per installation through a background daemon.
#[cfg(unix)]
mod daemon;
#[cfg(target_os = "linux")]
mod start;
#[cfg(test)]
mod test_support;
use clap::{Parser, Subcommand};
use std::{path::PathBuf, process::ExitCode};
use waymark_interconnect::installation;

#[derive(Parser)]
#[command(name = "devkit", about = "Waymark Devkit: a proxy for local processes")]
#[command(arg_required_else_help = true)]
struct Arguments {
    /// Persistent directory holding devkit.json
    #[cfg_attr(
        feature = "development",
        doc = "(default: <workspace>/target/waymark/devkit)"
    )]
    #[cfg_attr(
        not(feature = "development"),
        doc = "(default: $XDG_DATA_HOME/waymark or ~/.local/share/waymark)"
    )]
    #[arg(long, global = true, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Tracing filter; the command that starts the daemon also sets the daemon's filter
    #[arg(
        long,
        global = true,
        env = "WAYMARK_LOG",
        hide_env_values = true,
        default_value = "warn,waymark_proxy=info,waymark_interconnect=info,cloudflared=info"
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
    /// Expose http://127.0.0.1:<PORT> on <LABEL>.<zone>
    #[cfg(unix)]
    Proxy {
        /// Local HTTP port
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
        /// Most specific DNS label of the public hostname under the zone
        #[arg(long = "domain", value_name = "LABEL")]
        label: String,
        /// Public path prefix, forwarded without rewriting
        #[arg(long, default_value = "/")]
        path: String,
        /// Authorization, with the same values as the `waymark.auth` Docker label
        #[arg(long, default_value = "public")]
        authorization: String,
    },
    /// Serve T3 Code on t3.<zone> and code-server on code.<zone> to one Waymark user
    #[cfg(target_os = "linux")]
    Start {
        /// The Waymark user allowed in; both programs run as the local user
        #[arg(long, value_name = "NAME")]
        user: String,
    },
    /// Run the shared daemon; Devkit commands start it on demand
    #[cfg(unix)]
    #[command(name = "__daemon", hide = true)]
    Daemon,
}

#[tokio::main]
async fn main() -> ExitCode {
    let arguments = Arguments::parse();
    if let Err(code) = installation::init_logging(&arguments.log) {
        return code;
    }
    let path = match arguments
        .state_dir
        .map_or_else(default_state_dir, Ok)
        .and_then(|directory| installation::state_file("devkit", &directory))
    {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    match arguments.operation {
        Operation::Install { core } => installation::install(&core, &path).await,
        #[cfg(unix)]
        Operation::Proxy {
            port,
            label,
            path: prefix,
            authorization,
        } => {
            let service = daemon::config::ServiceConfig {
                label,
                backend: daemon::config::Backend::Port(port),
                path: prefix,
                authorization,
            };
            let cancellation = tokio_util::sync::CancellationToken::new();
            let work =
                daemon::commands::proxy(&path, &arguments.log, vec![service], cancellation.clone());
            installation::run_until_shutdown(
                async { work.await.map_err(Into::into) },
                &cancellation,
            )
            .await
        }
        #[cfg(target_os = "linux")]
        Operation::Start { user } => {
            let cancellation = tokio_util::sync::CancellationToken::new();
            let work = start::start(&path, &arguments.log, &user, cancellation.clone());
            installation::run_until_shutdown(
                async { work.await.map_err(Into::into) },
                &cancellation,
            )
            .await
        }
        #[cfg(unix)]
        Operation::Daemon => installation::exit(daemon::run(&path).await.map_err(Into::into)),
    }
}

#[cfg(feature = "development")]
fn default_state_dir() -> std::io::Result<PathBuf> {
    installation::development_state_dir(env!("CARGO_MANIFEST_DIR"), "devkit")
        .ok_or_else(|| std::io::Error::other("the workspace directory is unknown"))
}
/// `$XDG_DATA_HOME/waymark`, or `~/.local/share/waymark`.
#[cfg(not(feature = "development"))]
fn default_state_dir() -> std::io::Result<PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|path| path.join(".local/share"))
        })
        .map(|base| base.join("waymark"))
        .ok_or_else(|| std::io::Error::other("Cannot locate the data directory; use --state-dir"))
}
