use super::*;
use crate::test_support::scratch_directory;
use std::{fs, path::Path};

fn shell(directory: &Path, script: &str) -> Program {
    Program {
        name: "test-program",
        socket: directory.join("program.sock"),
        directory: directory.join("program"),
        command: vec!["sh".into(), "-c".into(), script.into()],
        environment: vec![("DIRECTORY".into(), directory.into())],
        log: directory.join("program.log"),
    }
}

async fn wait_for(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("condition within 10 seconds");
}

fn gone(pid: i32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |stat| {
        stat.rsplit_once(')')
            .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z'))
    })
}

#[test]
fn backoff_doubles_to_one_minute() {
    let delays: Vec<_> = (0..9).map(|n| backoff(n).as_secs()).collect();
    assert_eq!(delays, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
}

#[tokio::test]
async fn restarts_an_exited_program() {
    let directory = scratch_directory();
    let program = shell(directory.path(), "echo run >> \"$DIRECTORY/runs\"; exit 3");
    let stop = CancellationToken::new();
    let supervisor = tokio::spawn(supervise(program, Launcher::detect().await, stop.clone()));
    let runs = directory.path().join("runs");
    wait_for(|| fs::read_to_string(&runs).is_ok_and(|r| r.lines().count() >= 2)).await;
    stop.cancel();
    supervisor.await.unwrap();
}

#[tokio::test]
async fn stop_ends_descendants_and_steers_the_oom_killer() {
    let directory = scratch_directory();
    let program = shell(
        directory.path(),
        "sleep 60 & echo $! > \"$DIRECTORY/child\"; \
         setsid sleep 60 & echo $! > \"$DIRECTORY/session\"; wait",
    );
    let stop = CancellationToken::new();
    let supervisor = tokio::spawn(supervise(program, Launcher::detect().await, stop.clone()));
    let read = |name: &str| -> Option<i32> {
        fs::read_to_string(directory.path().join(name))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    wait_for(|| read("child").is_some() && read("session").is_some()).await;
    let (child, session) = (read("child").unwrap(), read("session").unwrap());
    wait_for(|| {
        fs::read_to_string(format!("/proc/{child}/oom_score_adj"))
            .is_ok_and(|score| score.trim() == "1000")
    })
    .await;
    stop.cancel();
    supervisor.await.unwrap();
    wait_for(|| gone(child) && gone(session)).await;
}

#[tokio::test]
async fn each_start_runs_in_its_own_systemd_scope() {
    let launcher = Launcher::detect().await;
    if !launcher.systemd_scope {
        eprintln!("skipped: no systemd user scopes");
        return;
    }
    let directory = scratch_directory();
    let program = shell(
        directory.path(),
        "cat /proc/self/cgroup >> \"$DIRECTORY/cgroups\"; exit 1",
    );
    let stop = CancellationToken::new();
    let supervisor = tokio::spawn(supervise(program, launcher, stop.clone()));
    let cgroups = directory.path().join("cgroups");
    wait_for(|| fs::read_to_string(&cgroups).is_ok_and(|c| c.lines().count() >= 2)).await;
    stop.cancel();
    supervisor.await.unwrap();
    let own = fs::read_to_string("/proc/self/cgroup").unwrap();
    let cgroups = fs::read_to_string(&cgroups).unwrap();
    let cgroups: Vec<_> = cgroups.lines().take(2).collect();
    assert!(
        cgroups
            .iter()
            .all(|c| c.ends_with(".scope") && *c != own.trim()),
        "{cgroups:?}"
    );
    assert_ne!(cgroups[0], cgroups[1]);
}
