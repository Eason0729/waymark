//! Descendants of a supervised program, read from `/proc`.
use std::{collections::HashMap, fs, io, path::Path};

/// A process identified by its PID and start time, which together survive PID reuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProcessIdentity {
    pub pid: i32,
    start_time: u64,
}

impl ProcessIdentity {
    /// The process, if `pid` still names the same one.
    pub fn is_alive(self) -> bool {
        stat(self.pid).is_some_and(|(_, start_time)| start_time == self.start_time)
    }
}

/// Every descendant of `root`, excluding `root`.
pub(crate) fn descendants(root: i32) -> Vec<ProcessIdentity> {
    let mut children: HashMap<i32, Vec<ProcessIdentity>> = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        if let Some((parent, start_time)) = stat(pid) {
            children
                .entry(parent)
                .or_default()
                .push(ProcessIdentity { pid, start_time });
        }
    }
    let mut found = Vec::new();
    let mut pending = vec![root];
    while let Some(parent) = pending.pop() {
        for child in children.remove(&parent).unwrap_or_default() {
            pending.push(child.pid);
            found.push(child);
        }
    }
    found
}

/// Raise `process`'s OOM score adjustment to the maximum, so the kernel kills it first,
/// unless it runs an executable from `program` (the program's own helper processes).
/// Unprivileged processes may raise their own adjustment but never lower it.
pub(crate) fn prefer_for_oom_kill(process: ProcessIdentity, program: &Path) -> io::Result<()> {
    let path = format!("/proc/{}/oom_score_adj", process.pid);
    if fs::read_to_string(&path)?.trim() == "1000"
        || fs::read_link(format!("/proc/{}/exe", process.pid))?.starts_with(program)
        || !process.is_alive()
    {
        return Ok(());
    }
    fs::write(path, "1000")
}

/// Parent PID and start time (fields 4 and 22 of `/proc/<pid>/stat`).
fn stat(pid: i32) -> Option<(i32, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name may contain spaces and parentheses; fields resume after the last ')'.
    let mut fields = stat.get(stat.rfind(')')? + 2..)?.split_ascii_whitespace();
    let parent = fields.nth(1)?.parse().ok()?;
    let start_time = fields.nth(17)?.parse().ok()?;
    Some((parent, start_time))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_nested_descendants() {
        // A test run inside a program that `devkit start` supervises inherits the maximum.
        let own = fs::read_to_string("/proc/self/oom_score_adj").unwrap();
        let mut shell = std::process::Command::new("sh")
            .args(["-c", "sleep 30 & sh -c 'sleep 30; true' & wait"])
            .spawn()
            .unwrap();
        let root = i32::try_from(shell.id()).unwrap();
        let mut found = Vec::new();
        for _ in 0..200 {
            found = descendants(root);
            if found.len() == 3 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(found.len(), 3, "{found:?}");
        for process in &found {
            prefer_for_oom_kill(*process, Path::new("/nonexistent")).unwrap();
            let score = fs::read_to_string(format!("/proc/{}/oom_score_adj", process.pid)).unwrap();
            assert_eq!(score.trim(), "1000");
        }
        assert_eq!(
            fs::read_to_string("/proc/self/oom_score_adj").unwrap(),
            own,
            "the parent keeps its adjustment"
        );
        for process in found {
            rustix::process::kill_process(
                rustix::process::Pid::from_raw(process.pid).unwrap(),
                rustix::process::Signal::KILL,
            )
            .ok();
        }
        shell.kill().ok();
        shell.wait().unwrap();
    }
}
