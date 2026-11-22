//! Give each program its own OOM kill group and restart it with backoff.
use rustix::process::{Pid, Signal, kill_process_group};
use std::{
    ffi::OsString,
    fs::OpenOptions,
    io,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    process::{ExitStatus, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::{
    process::{Child, Command},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

/// A run of this length resets the backoff.
const STABLE_RUN: Duration = Duration::from_secs(300);
const MAXIMUM_BACKOFF: Duration = Duration::from_secs(60);
/// Grace between SIGTERM and SIGKILL when stopping.
const STOP_GRACE: Duration = Duration::from_secs(10);
static NEXT_SCOPE: AtomicU64 = AtomicU64::new(0);

pub(super) struct Program {
    pub name: &'static str,
    /// The Unix socket the program listens on; a stale one is removed before each start.
    pub socket: PathBuf,
    pub command: Vec<OsString>,
    pub environment: Vec<(OsString, OsString)>,
    pub log: PathBuf,
}

/// How programs are launched, as far as this machine supports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Launcher {
    /// A transient systemd user scope per start, when available.
    pub systemd_scope: bool,
    /// util-linux `setpriv` sends SIGTERM to the program when this command dies.
    pub parent_death_signal: bool,
}

impl Launcher {
    pub async fn detect() -> Self {
        let launcher = Self {
            systemd_scope: succeeds(
                "systemd-run",
                &[
                    "--user",
                    "--scope",
                    "--quiet",
                    "--collect",
                    "--property=OOMPolicy=kill",
                    "--",
                    "true",
                ],
            )
            .await,
            parent_death_signal: succeeds("setpriv", &["--pdeathsig", "TERM", "--", "true"]).await,
        };
        if !launcher.systemd_scope {
            eprintln!(
                "systemd user scopes with OOMPolicy=kill are unavailable; using process groups for cleanup"
            );
        }
        if !launcher.parent_death_signal {
            eprintln!("setpriv is unavailable; programs outlive Devkit if it is killed");
        }
        launcher
    }

    /// The command line that runs `command` under this launcher.
    fn command_line<'a>(
        self,
        program: &'a Program,
        scope: Option<&'a str>,
    ) -> Vec<&'a std::ffi::OsStr> {
        let mut line: Vec<&std::ffi::OsStr> = Vec::new();
        if let Some(scope) = scope {
            // With --scope, systemd-run moves itself into the scope and execs the rest.
            line.extend(
                [
                    "systemd-run",
                    "--user",
                    "--scope",
                    "--quiet",
                    "--collect",
                    "--property=OOMPolicy=kill",
                    "--property=TimeoutStopSec=10s",
                    "--unit",
                    scope,
                    "--",
                ]
                .map(std::ffi::OsStr::new),
            );
        }
        if self.parent_death_signal {
            line.extend(["setpriv", "--pdeathsig", "TERM", "--"].map(std::ffi::OsStr::new));
        }
        line.extend(program.command.iter().map(OsString::as_os_str));
        line
    }
}

async fn succeeds(program: &str, arguments: &[&str]) -> bool {
    Command::new(program)
        .args(arguments)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success())
}

/// Delay before restart number `failures + 1`: 1 s doubling to one minute.
fn backoff(failures: u32) -> Duration {
    Duration::from_secs(1u64 << failures.min(6)).min(MAXIMUM_BACKOFF)
}

pub(super) async fn supervise(program: Program, launcher: Launcher, stop: CancellationToken) {
    let mut failures = 0;
    loop {
        if stop.is_cancelled() {
            return;
        }
        let started = Instant::now();
        let scope = launcher.systemd_scope.then(|| {
            format!(
                "waymark-devkit-{}-{}-{}.scope",
                program.name,
                std::process::id(),
                NEXT_SCOPE.fetch_add(1, Ordering::Relaxed)
            )
        });
        let outcome = match spawn(&program, launcher, scope.as_deref()) {
            Ok(child) => run(child, &program.socket, scope.as_deref(), &stop).await,
            Err(error) => Err(error),
        };
        if stop.is_cancelled() {
            return;
        }
        if started.elapsed() >= STABLE_RUN {
            failures = 0;
        }
        let delay = backoff(failures);
        failures = failures.saturating_add(1);
        let reason = match outcome {
            Ok(status) => status.to_string(),
            Err(error) => error.to_string(),
        };
        eprintln!(
            "{} stopped ({reason}); restarting in {} s, see {}",
            program.name,
            delay.as_secs(),
            program.log.display()
        );
        tokio::select! {
            () = tokio::time::sleep(delay) => (),
            () = stop.cancelled() => return,
        }
    }
}

fn spawn(program: &Program, launcher: Launcher, scope: Option<&str>) -> io::Result<Child> {
    // A killed program leaves its socket behind, and binding over it fails.
    match std::fs::remove_file(&program.socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => (),
    }
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&program.log)?;
    let working_dir = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && path.is_dir())
        .unwrap_or_else(|| PathBuf::from("/"));
    // Set the score before the app can spawn anything. The shell then becomes the launcher.
    Command::new("/bin/sh")
        .args([
            "-c",
            "printf 1000 > /proc/self/oom_score_adj; exec \"$@\"",
            "devkit",
        ])
        .args(launcher.command_line(program, scope))
        .envs(program.environment.iter().map(|(k, v)| (k, v)))
        .current_dir(working_dir)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0)
        .spawn()
}

/// Wait for the program to exit, or stop it; then end what it left behind.
async fn run(
    mut child: Child,
    socket: &std::path::Path,
    scope: Option<&str>,
    stop: &CancellationToken,
) -> io::Result<ExitStatus> {
    let pid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .ok_or_else(|| io::Error::other("program exited before supervision"))?;
    let status = tokio::select! {
        status = child.wait() => status,
        () = stop.cancelled() => terminate(&mut child, pid).await,
    };
    if let Some(scope) = scope {
        // Stop the scope even when the app exits first. Its terminals can have their own sessions.
        succeeds("systemctl", &["--user", "--quiet", "stop", scope]).await;
    } else {
        signal_group(pid, Signal::KILL);
    }
    let _ = std::fs::remove_file(socket);
    status
}

async fn terminate(child: &mut Child, pid: i32) -> io::Result<ExitStatus> {
    signal_group(pid, Signal::TERM);
    match tokio::time::timeout(STOP_GRACE, child.wait()).await {
        Ok(status) => status,
        Err(_) => {
            signal_group(pid, Signal::KILL);
            child.wait().await
        }
    }
}

fn signal_group(leader: i32, signal: Signal) {
    if let Some(group) = Pid::from_raw(leader) {
        let _ = kill_process_group(group, signal);
    }
}

#[cfg(test)]
mod tests;
