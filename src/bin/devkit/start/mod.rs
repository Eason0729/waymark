//! `devkit start`: run T3 Code and code-server behind Waymark and keep them running.
//! `just devkit-install` places both programs in `<state-dir>/programs`; `just devkit-programs`
//! does so for development builds.
//! Both listen on Unix sockets in the installation's private runtime directory, because
//! their own authentication is off and loopback is open to every local user.
mod mcp_forwarder;
mod supervisor;

use crate::daemon::{
    commands,
    config::{Backend, ServiceConfig},
    lifecycle::RuntimeDirectory,
};
use mcp_forwarder::McpForwarder;
use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
};
use supervisor::{Launcher, Program};
use tokio_util::sync::CancellationToken;
use waymark::program::private_directory;

/// Each program's name, also its directory under `programs/`, its home directory, its log
/// and its socket in the runtime directory.
const T3_CODE: &str = "t3-code";
const CODE_SERVER: &str = "code-server";
/// Directories in the installation's state directory.
const PROGRAMS: &str = "programs";
const LOGS: &str = "logs";
/// Held in the runtime directory by the installation's single `start`.
const START_LOCK: &str = "start.lock";

/// Serve T3 Code at `t3.<zone>` and code-server at `code.<zone>` to `user` until `stop`.
pub(crate) async fn start(
    state_file: &Path,
    log_filter: &str,
    user: &str,
    stop: CancellationToken,
) -> io::Result<()> {
    if user.is_empty() {
        return Err(io::Error::other("--user must not be empty"));
    }
    let state = state_file
        .parent()
        .expect("state file inside its directory")
        .to_owned();
    let authorization = waymark::proxy::Authorization::NamedUser(user.to_owned());
    let runtime = RuntimeDirectory::for_installation(state_file)?;
    let _only_start = lock_start(&runtime)?;
    let t3_code_socket = runtime.unix_socket(&format!("{T3_CODE}.sock"))?;
    let mcp_forwarder = McpForwarder::bind(&t3_code_socket).await?;
    let t3_code = t3_code(&state, t3_code_socket, &mcp_forwarder.endpoint()?)?;
    let code_server = code_server(&state, runtime.unix_socket(&format!("{CODE_SERVER}.sock"))?)?;
    let services: Vec<_> = [("t3", &t3_code), ("code", &code_server)]
        .into_iter()
        .map(|(label, program)| ServiceConfig {
            label: label.into(),
            backend: Backend::Socket(program.socket.clone()),
            path: "/".into(),
            authorization: authorization.clone(),
        })
        .collect();

    let launcher = Launcher::detect().await;
    // Core accepts the labels before the programs start, so a `start` of another
    // installation in the zone fails before it runs anything.
    let Some(command) = commands::attach(state_file, log_filter, &services, &stop).await? else {
        return Ok(());
    };
    let Some(command) = commands::ready(command, &stop).await? else {
        return Ok(());
    };
    let programs = stop.child_token();
    let supervisors = tokio::spawn({
        let programs = programs.clone();
        async move {
            tokio::join!(
                mcp_forwarder.run(programs.clone()),
                supervisor::supervise(t3_code, launcher, programs.clone()),
                supervisor::supervise(code_server, launcher, programs),
            );
        }
    });
    let result = commands::serve(command, &services, &stop).await;
    programs.cancel();
    supervisors.await.map_err(io::Error::other)?;
    result
}

fn t3_code(state: &Path, socket: PathBuf, mcp_endpoint: &str) -> io::Result<Program> {
    let program = installed(state, T3_CODE, "node")?;
    let home = state.join(T3_CODE);
    private_directory(&home)?;
    Ok(Program {
        name: T3_CODE,
        socket: socket.clone(),
        command: vec![
            program.join("node").into(),
            program.join("dist/bin.mjs").into(),
            "serve".into(),
            "--base-dir".into(),
            home.into(),
        ],
        environment: vec![
            // Waymark authenticates every request; see devkit/t3-code/0001-unsafe-no-auth.patch.
            ("T3CODE_UNSAFE_NO_AUTH".into(), "1".into()),
            // See devkit/t3-code/0003-unix-socket.patch.
            ("T3CODE_SOCKET".into(), socket.into()),
            ("T3CODE_MCP_ENDPOINT".into(), mcp_endpoint.into()),
            ("T3CODE_TELEMETRY_ENABLED".into(), "false".into()),
            ("T3CODE_NO_BROWSER".into(), "1".into()),
        ],
        log: log_file(state, T3_CODE)?,
    })
}

fn code_server(state: &Path, socket: PathBuf) -> io::Result<Program> {
    let program = installed(state, CODE_SERVER, "bin/code-server")?;
    let home = state.join(CODE_SERVER);
    private_directory(&home)?;
    let argument = |name: &str, path: PathBuf| -> [OsString; 2] { [name.into(), path.into()] };
    let mut command = vec![
        program.join("bin/code-server").into(),
        "--socket-mode".into(),
        "600".into(),
        "--auth".into(),
        "none".into(),
        // A proxied loopback page would share the origin of the unauthenticated code-server.
        "--disable-proxy".into(),
        "--disable-telemetry".into(),
        "--disable-update-check".into(),
    ];
    command.extend(argument("--socket", socket.clone()));
    command.extend(argument("--config", home.join("config.yaml")));
    command.extend(argument("--user-data-dir", home.join("data")));
    command.extend(argument("--extensions-dir", home.join("extensions")));
    Ok(Program {
        name: CODE_SERVER,
        socket,
        command,
        environment: Vec::new(),
        log: log_file(state, CODE_SERVER)?,
    })
}

/// The program directory, once `executable` exists inside it.
fn installed(state: &Path, name: &str, executable: &str) -> io::Result<PathBuf> {
    let directory = state.join(PROGRAMS).join(name);
    if directory.join(executable).is_file() {
        Ok(directory)
    } else {
        let recipe = if cfg!(feature = "development") {
            "devkit-programs"
        } else {
            "devkit-install"
        };
        Err(io::Error::other(format!(
            "{name} is not installed in {}; run `just {recipe}`",
            directory.display()
        )))
    }
}

fn log_file(state: &Path, name: &str) -> io::Result<PathBuf> {
    let logs = state.join(LOGS);
    private_directory(&logs)?;
    Ok(logs.join(format!("{name}.log")))
}

/// Hold the installation's single `start`: a second one would take over the program sockets.
fn lock_start(runtime: &RuntimeDirectory) -> io::Result<std::fs::File> {
    let lock = runtime.open_lock(START_LOCK)?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(std::fs::TryLockError::WouldBlock) => Err(io::Error::other(
            "`devkit start` is already running for this installation",
        )),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::scratch_directory;

    #[test]
    fn only_one_start_per_installation() {
        let directory = scratch_directory();
        let runtime = RuntimeDirectory(directory.path().to_owned());
        let first = lock_start(&runtime).unwrap();
        assert!(lock_start(&runtime).is_err());
        drop(first);
        // A process that a concurrent test spawns holds a copy of the released lock
        // until it executes its program.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while let Err(error) = lock_start(&runtime) {
            assert!(std::time::Instant::now() < deadline, "{error}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
