//! Keep one program running: restart it with backoff and let the OOM killers spare it.
//! systemd-oomd kills whole cgroups, so each start runs in its own systemd user scope when
//! available; the kernel OOM killer is steered toward descendants outside the program.
use super::process_tree::{self, ProcessIdentity};
use rustix::process::{Pid, Signal, kill_process, kill_process_group};
use std::{
    ffi::OsString,
    fs::OpenOptions,
    io,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    process::{ExitStatus, Stdio},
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
const DESCENDANT_SCAN: Duration = Duration::from_secs(1);

pub(super) struct Program {
    pub name: &'static str,
    /// The Unix socket the program listens on; a stale one is removed before each start.
    pub socket: PathBuf,
    /// Installed program files; processes running an executable from here keep their OOM score.
    pub directory: PathBuf,
    pub command: Vec<OsString>,
    pub environment: Vec<(OsString, OsString)>,
    pub log: PathBuf,
}

/// How programs are launched, as far as this machine supports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Launcher {
    /// A transient systemd user scope per start; otherwise only a process group.
    pub systemd_scope: bool,
    /// util-linux `setpriv` sends SIGTERM to the program when this command dies.
    pub parent_death_signal: bool,
}

impl Launcher {
    pub async fn detect() -> Self {
        let launcher = Self {
            systemd_scope: succeeds(
                "systemd-run",
                &["--user", "--scope", "--quiet", "--collect", "--", "true"],
            )
            .await,
            parent_death_signal: succeeds("setpriv", &["--pdeathsig", "TERM", "--", "true"]).await,
        };
        if !launcher.systemd_scope {
            eprintln!(
                "systemd user scopes are unavailable; a systemd-oomd kill may stop Devkit too"
            );
        }
        if !launcher.parent_death_signal {
            eprintln!("setpriv is unavailable; programs outlive Devkit if it is killed");
        }
        launcher
    }

    /// The command line that runs `command` under this launcher.
    fn command_line(self, program: &Program) -> Vec<&std::ffi::OsStr> {
        let mut line: Vec<&std::ffi::OsStr> = Vec::new();
        if self.systemd_scope {
            // With --scope, systemd-run moves itself into the scope and execs the rest.
            line.extend(
                [
                    "systemd-run",
                    "--user",
                    "--scope",
                    "--quiet",
                    "--collect",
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
        let started = Instant::now();
        let outcome = match spawn(&program, launcher) {
            Ok(child) => run(child, &program, &stop).await,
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

fn spawn(program: &Program, launcher: Launcher) -> io::Result<Child> {
    // A killed program leaves its socket behind, and binding over it fails.
    match std::fs::remove_file(&program.socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => (),
    }
    let line = launcher.command_line(program);
    let (executable, arguments) = line
        .split_first()
        .expect("program command names an executable");
    let mut command = Command::new(executable);
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&program.log)?;
    command
        .args(arguments)
        .envs(program.environment.iter().map(|(k, v)| (k, v)))
        .current_dir(std::env::var_os("HOME").unwrap_or_else(|| "/".into()))
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0)
        .spawn()
}

/// Wait for the program to exit, or stop it; then end what it left behind.
async fn run(
    mut child: Child,
    program: &Program,
    stop: &CancellationToken,
) -> io::Result<ExitStatus> {
    let pid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .ok_or_else(|| io::Error::other("program exited before supervision"))?;
    let mut descendants = Vec::new();
    let mut scan = tokio::time::interval(DESCENDANT_SCAN);
    let status = loop {
        tokio::select! {
            status = child.wait() => break status?,
            () = stop.cancelled() => {
                descendants = process_tree::descendants(pid);
                break terminate(&mut child, pid).await?;
            }
            _ = scan.tick() => {
                descendants = process_tree::descendants(pid);
                for process in &descendants {
                    let _ = process_tree::prefer_for_oom_kill(*process, &program.directory);
                }
            }
        }
    };
    // Orphans leave the tree when the program exits; the last scan still names them.
    signal_group(pid, Signal::KILL);
    for process in descendants.into_iter().filter(|p| p.is_alive()) {
        kill(process, Signal::KILL);
    }
    Ok(status)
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

fn kill(process: ProcessIdentity, signal: Signal) {
    if let Some(pid) = Pid::from_raw(process.pid) {
        let _ = kill_process(pid, signal);
    }
}

#[cfg(test)]
mod tests;
