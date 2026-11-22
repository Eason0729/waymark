//! Plumbing shared by the Core, Edge and Devkit programs: state locations, logging and shutdown.
use std::{
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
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

/// `{directory}/{program}.json` in the private directory `directory`.
pub fn state_file(program: &str, directory: &Path) -> io::Result<PathBuf> {
    if !directory.is_absolute() {
        return Err(io::Error::other(
            "the state directory must be an absolute path",
        ));
    }
    private_directory(directory)?;
    Ok(directory.join(format!("{program}.json")))
}

/// Ensure `path` is a directory that only the current user can access (mode 0700).
/// Creates it when missing. An existing directory of the current user that only it can
/// write, such as a bind mount Docker created with mode 0755, becomes 0700.
pub fn private_directory(path: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::getuid().as_raw()
        || metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::other(format!(
            "{} must be a directory that only the current user can write",
            path.display()
        )));
    }
    if metadata.mode() & 0o077 != 0 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// `<package>/target/waymark/{program}` in a build with the `development` feature.
pub fn development_state_dir(program: &str) -> Option<PathBuf> {
    cfg!(feature = "development").then(|| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/waymark")
            .join(program)
    })
}

/// On a shutdown signal, cancel `work` and still wait for it to finish cleanly.
pub async fn run_until_shutdown(
    work: impl Future<Output = Result<(), Box<dyn std::error::Error>>>,
    cancellation: &CancellationToken,
) -> ExitCode {
    tokio::pin!(work);
    tokio::select! {
        result = &mut work => exit(result),
        signal = shutdown_signal() => {
            cancellation.cancel();
            let result = work.await;
            exit(signal.map_err(Into::into).and(result))
        }
    }
}

/// Wait for SIGINT, SIGTERM or SIGHUP.
/// A closed terminal sends SIGHUP; its default action would skip the caller's cleanup.
pub async fn shutdown_signal() -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminated = signal(SignalKind::terminate())?;
    let mut hung_up = signal(SignalKind::hangup())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        _ = terminated.recv() => Ok(()),
        _ = hung_up.recv() => Ok(()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn private_directory_tightens_only_a_directory_no_one_else_can_write() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/program/unit");
        std::fs::create_dir_all(&root).unwrap();
        let root = tempfile::tempdir_in(root).unwrap();
        let directory = root.path().join("state");
        let mode = || std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777;
        private_directory(&directory).unwrap();
        assert_eq!(mode(), 0o700);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        private_directory(&directory).unwrap();
        assert_eq!(mode(), 0o700);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(private_directory(&directory).is_err());
        assert!(state_file("edge", Path::new("relative")).is_err());
    }

    #[tokio::test]
    async fn hangup_requests_shutdown() {
        use futures_util::FutureExt;
        let signal = shutdown_signal();
        tokio::pin!(signal);
        // The first poll installs the handlers, so SIGHUP no longer ends the test process.
        assert!((&mut signal).now_or_never().is_none());
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::HUP)
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), signal)
            .await
            .expect("SIGHUP requests shutdown")
            .unwrap();
    }
}
