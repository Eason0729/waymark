//! Workspace development and code-generation tasks (`cargo run -p xtask -- <task>`).
mod dashboard_dev;

use std::path::Path;

type Error = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (Some("export-dashboard-api"), None) => export_dashboard_api(),
        (Some("dashboard-dev"), None) => dashboard_dev::run().await,
        _ => Err("usage: cargo run -p xtask -- <export-dashboard-api|dashboard-dev>".into()),
    }
}

fn export_dashboard_api() -> Result<(), Error> {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let destination = workspace.join("target/dashboard/openapi.json");
    std::fs::create_dir_all(destination.parent().expect("output directory"))?;
    std::fs::write(
        destination,
        waymark::management::http::openapi::document().to_pretty_json()?,
    )?;
    Ok(())
}
