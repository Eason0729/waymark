//! Program plumbing shared by the Edge and Devkit Interconnect clients:
//! the state file location, the interactive installation, logging and shutdown.
use super::Installation;
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};
use tokio_util::sync::CancellationToken;

/// Install `tracing` with `filter` on stderr; the filter comes from `--log` or `WAYMARK_LOG`.
pub fn init_logging(filter: &str) -> Result<(), ExitCode> {
    let Ok(filter) = tracing_subscriber::EnvFilter::try_new(filter) else {
        eprintln!("the log filter is invalid");
        return Err(ExitCode::FAILURE);
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    Ok(())
}

/// `{directory}/{program}.json`, creating `directory` with mode 0700 when missing.
pub fn state_file(program: &str, directory: &Path) -> std::io::Result<PathBuf> {
    let directory = std::path::absolute(directory)?;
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

/// `<workspace>/target/waymark/{program}` for a binary built from `manifest_dir` in this workspace.
pub fn development_state_dir(manifest_dir: &str, program: &str) -> Option<PathBuf> {
    Path::new(manifest_dir)
        .ancestors()
        .nth(2)
        .map(|workspace| workspace.join("target/waymark").join(program))
}

/// Install the client through Core's approval page; an interrupted installation resumes on the next run.
pub async fn install(core: &str, path: &Path) -> ExitCode {
    tokio::select! {
        result = approve_and_confirm(core, path) => exit(result),
        _ = tokio::signal::ctrl_c() => {
            eprintln!("Installation interrupted. Run the same command to resume.");
            ExitCode::from(130)
        }
    }
}

async fn approve_and_confirm(core: &str, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut installation = Installation::open(core, path)?;
    if let Some(url) = installation.approval_url().await? {
        println!("Approve this installation: {url}");
        std::io::stdout().flush()?;
        while !installation.confirm().await? {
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

/// On a shutdown signal, cancel `work` and still wait for it to finish cleanly.
pub async fn run_until_shutdown(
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

/// Wait for SIGINT, or on Unix SIGTERM or SIGHUP.
/// A closed terminal sends SIGHUP; its default action would skip the caller's cleanup.
pub async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminated = signal(SignalKind::terminate())?;
        let mut hung_up = signal(SignalKind::hangup())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminated.recv() => Ok(()),
            _ = hung_up.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

/// Print an error to stderr and map the result to the process exit code.
pub fn exit(result: Result<(), Box<dyn std::error::Error>>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
