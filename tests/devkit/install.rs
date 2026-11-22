use crate::installation::{ApprovingCore, directory};

#[tokio::test]
async fn installs_through_core_and_resumes_without_a_second_approval() {
    let core = ApprovingCore::start().await;
    let dir = directory();
    // The development feature replaces the data directory defaults.
    let kinds: &[&str] = if cfg!(feature = "development") {
        &["argument"]
    } else {
        &["argument", "xdg", "home", "relative-xdg"]
    };
    for &kind in kinds {
        let base = dir.path().join(kind);
        let home = base.join("home");
        let xdg = base.join("data");
        let path = match kind {
            "argument" => base.join("explicit/devkit.json"),
            "xdg" => xdg.join("waymark/devkit.json"),
            _ => home.join(".local/share/waymark/devkit.json"),
        };
        let install = || {
            let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_devkit"));
            command
                .args(["install", "--core", &core.origin])
                .env("HOME", &home)
                .env_remove("XDG_DATA_HOME");
            match kind {
                "argument" => {
                    command.arg("--state-dir").arg(path.parent().unwrap());
                }
                "xdg" => {
                    command.env("XDG_DATA_HOME", &xdg);
                }
                "relative-xdg" => {
                    command.env("XDG_DATA_HOME", "relative-data");
                }
                _ => (),
            }
            command
        };
        core.install_and_resume("devkit", install, &path).await;
    }
    core.shutdown().await;
}
