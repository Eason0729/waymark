//! `devkit start`: run T3 Code and code-server behind Waymark and keep them running.
//! `just devkit-install` places both programs in `<state-dir>/programs`.
mod process_tree;
mod supervisor;

use crate::daemon::{
    commands,
    config::{Backend, ServiceConfig},
};
use std::{
    ffi::OsString,
    io,
    net::{Ipv4Addr, TcpListener},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
use supervisor::{Launcher, Program};
use tokio_util::sync::CancellationToken;

/// Serve T3 Code at `t3.<zone>` and code-server at `code.<zone>` to `user` until `stop`.
pub(crate) async fn start(
    state_file: &Path,
    log_filter: &str,
    user: &str,
    stop: CancellationToken,
) -> io::Result<()> {
    let state = state_file
        .parent()
        .expect("state file inside its directory")
        .to_owned();
    let authorization = format!("user:{user}");
    let t3_code = t3_code(&state, free_port()?)?;
    let code_server = code_server(&state, free_port()?)?;
    let services: Vec<_> = [("t3", &t3_code), ("code", &code_server)]
        .into_iter()
        .map(|(label, program)| ServiceConfig {
            label: label.into(),
            backend: Backend::Port(program.port),
            path: "/".into(),
            authorization: authorization.clone(),
        })
        .collect();
    for service in &services {
        service.validate()?;
    }

    let launcher = Launcher::detect().await;
    // Core accepts the labels before the programs start, so a rejected second `start`
    // never runs beside the first one on the same state.
    let Some(command) = commands::attach(state_file, log_filter, &services, &stop).await? else {
        return Ok(());
    };
    let programs = stop.child_token();
    let supervisors = tokio::spawn({
        let programs = programs.clone();
        async move {
            tokio::join!(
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

fn t3_code(state: &Path, port: u16) -> io::Result<Program> {
    let program = installed(state, "t3-code", "node")?;
    let home = private_directory(&state.join("t3-code"))?;
    Ok(Program {
        name: "t3-code",
        port,
        directory: program.clone(),
        command: vec![
            program.join("node").into(),
            program.join("dist/bin.mjs").into(),
            "serve".into(),
            "--host".into(),
            Ipv4Addr::LOCALHOST.to_string().into(),
            "--port".into(),
            port.to_string().into(),
            "--base-dir".into(),
            home.into(),
        ],
        environment: vec![
            // Waymark authenticates every request; see programs/t3-code/0001-unsafe-no-auth.patch.
            ("T3CODE_UNSAFE_NO_AUTH".into(), "1".into()),
            ("T3CODE_TELEMETRY_ENABLED".into(), "false".into()),
            ("T3CODE_NO_BROWSER".into(), "1".into()),
        ],
        log: log_file(state, "t3-code")?,
    })
}

fn code_server(state: &Path, port: u16) -> io::Result<Program> {
    let program = installed(state, "code-server", "bin/code-server")?;
    let home = private_directory(&state.join("code-server"))?;
    let argument = |name: &str, path: PathBuf| -> [OsString; 2] { [name.into(), path.into()] };
    let mut command = vec![
        program.join("bin/code-server").into(),
        "--bind-addr".into(),
        format!("{}:{port}", Ipv4Addr::LOCALHOST).into(),
        "--auth".into(),
        "none".into(),
        "--disable-telemetry".into(),
        "--disable-update-check".into(),
    ];
    command.extend(argument("--config", home.join("config.yaml")));
    command.extend(argument("--user-data-dir", home.join("data")));
    command.extend(argument("--extensions-dir", home.join("extensions")));
    Ok(Program {
        name: "code-server",
        port,
        directory: program.clone(),
        command,
        environment: Vec::new(),
        log: log_file(state, "code-server")?,
    })
}

/// The program directory, once `executable` exists inside it.
fn installed(state: &Path, name: &str, executable: &str) -> io::Result<PathBuf> {
    let directory = state.join("programs").join(name);
    if directory.join(executable).is_file() {
        Ok(directory)
    } else {
        Err(io::Error::other(format!(
            "{name} is not installed in {}; run `just devkit-install`",
            directory.display()
        )))
    }
}

fn log_file(state: &Path, name: &str) -> io::Result<PathBuf> {
    Ok(private_directory(&state.join("logs"))?.join(format!("{name}.log")))
}

fn private_directory(path: &Path) -> io::Result<PathBuf> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    Ok(path.to_owned())
}

/// A loopback port free now; a later conflict fails that program's start and is retried.
fn free_port() -> io::Result<u16> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port())
}
