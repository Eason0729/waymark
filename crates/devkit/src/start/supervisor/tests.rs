use super::*;
use crate::test_support::scratch_directory;
use std::{fs, path::Path};

fn shell(directory: &Path, script: &str) -> Program {
    Program {
        name: "test-program",
        socket: directory.join("program.sock"),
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
async fn program_and_child_inherit_the_launch_score() {
    let own_score = fs::read_to_string("/proc/self/oom_score_adj").unwrap();
    let directory = scratch_directory();
    let program = shell(
        directory.path(),
        "read score < /proc/self/oom_score_adj; echo \"$score\" > \"$DIRECTORY/score\"; \
         sleep 60 & echo $! > \"$DIRECTORY/child\"; wait",
    );
    let stop = CancellationToken::new();
    let supervisor = tokio::spawn(supervise(program, Launcher::detect().await, stop.clone()));
    let child = directory.path().join("child");
    let read_pid = || fs::read_to_string(&child).ok()?.trim().parse::<i32>().ok();
    wait_for(|| read_pid().is_some()).await;
    let child = read_pid().unwrap();
    let program_score = fs::read_to_string(directory.path().join("score")).unwrap();
    let child_score = fs::read_to_string(format!("/proc/{child}/oom_score_adj")).unwrap();
    stop.cancel();
    supervisor.await.unwrap();
    wait_for(|| gone(child)).await;
    assert_eq!(program_score.trim(), "1000");
    assert_eq!(child_score.trim(), "1000");
    assert_eq!(
        fs::read_to_string("/proc/self/oom_score_adj").unwrap(),
        own_score
    );
}

#[tokio::test]
async fn each_start_runs_in_its_own_oom_scope_and_cleans_up_detached_processes() {
    let launcher = Launcher::detect().await;
    if !launcher.systemd_scope {
        eprintln!("skipped: no systemd user scopes");
        return;
    }
    let directory = scratch_directory();
    let program = shell(
        directory.path(),
        "cat /proc/self/cgroup >> \"$DIRECTORY/cgroups\"; \
         setsid sleep 60 & echo $! >> \"$DIRECTORY/children\"; \
         test ! -e \"$DIRECTORY/restarted\" || wait; \
         touch \"$DIRECTORY/restarted\"; exit 1",
    );
    let stop = CancellationToken::new();
    let supervisor = tokio::spawn(supervise(program, launcher, stop.clone()));
    let cgroups = directory.path().join("cgroups");
    let children = directory.path().join("children");
    wait_for(|| fs::read_to_string(&children).is_ok_and(|c| c.lines().count() >= 2)).await;
    let children = fs::read_to_string(&children).unwrap();
    let mut children = children.lines().map(|pid| pid.parse::<i32>().unwrap());
    let first = children.next().unwrap();
    let second = children.next().unwrap();
    let cgroups = fs::read_to_string(cgroups).unwrap();
    let cgroups: Vec<_> = cgroups.lines().take(2).collect();
    let cgroup = cgroups[1].strip_prefix("0::").unwrap();
    let oom_group = fs::read_to_string(format!("/sys/fs/cgroup{cgroup}/memory.oom.group"));
    let cleaned_up_before_restart = gone(first);
    stop.cancel();
    supervisor.await.unwrap();
    wait_for(|| gone(second)).await;
    assert!(cleaned_up_before_restart);
    assert_eq!(oom_group.unwrap().trim(), "1");
    let own = fs::read_to_string("/proc/self/cgroup").unwrap();
    assert!(
        cgroups
            .iter()
            .all(|c| c.ends_with(".scope") && *c != own.trim()),
        "{cgroups:?}"
    );
    assert_ne!(cgroups[0], cgroups[1]);
}
