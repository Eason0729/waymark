use crate::installation::{ApprovingCore, directory};

#[tokio::test]
async fn installs_through_core_and_resumes_without_a_second_approval() {
    let core = ApprovingCore::start().await;
    let dir = directory();
    let executable = env!("CARGO_BIN_EXE_edge");
    #[cfg(not(feature = "development"))]
    {
        let unset = tokio::process::Command::new(executable)
            .args(["install", "--core", &core.origin])
            .env_remove("WAYMARK_STATE_DIR")
            .output()
            .await
            .unwrap();
        assert!(!unset.status.success());
        assert!(String::from_utf8_lossy(&unset.stderr).contains("WAYMARK_STATE_DIR"));
    }
    for kind in ["argument", "environment"] {
        let state_dir = dir.path().join(kind).join("data");
        let install = || {
            let mut command = tokio::process::Command::new(executable);
            command
                .args(["install", "--core", &core.origin])
                .env_remove("WAYMARK_STATE_DIR");
            if kind == "argument" {
                command.arg("--state-dir").arg(&state_dir);
            } else {
                command.env("WAYMARK_STATE_DIR", &state_dir);
            }
            command
        };
        core.install_and_resume("edge", install, &state_dir.join("edge.json"))
            .await;
    }
    core.shutdown().await;
}
