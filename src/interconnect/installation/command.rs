//! The `install` command shared by Edge and Devkit.
use super::Installation;
use crate::program::{exit, shutdown_signal};
use std::{io::Write, path::Path, process::ExitCode, time::Duration};

/// Install the client through Core's approval page; an interrupted installation resumes on the next run.
pub async fn install(core: &str, path: &Path) -> ExitCode {
    tokio::select! {
        result = approve_and_confirm(core, path) => exit(result),
        signal = shutdown_signal() => match signal {
            Ok(()) => {
                eprintln!("Installation interrupted. Run the same command to resume.");
                ExitCode::from(130)
            }
            Err(error) => exit(Err(error.into())),
        }
    }
}

async fn approve_and_confirm(core: &str, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut installation = Installation::open(core, path)?;
    if let Some(url) = installation.approval_url().await? {
        println!("Approve this installation: {url}");
        std::io::stdout().flush()?;
        while !installation.confirm().await? {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    let access_token = installation.access_token().await?;
    println!(
        "Installed client {}. Credentials saved to {}",
        access_token.installation_id,
        path.display()
    );
    Ok(())
}
