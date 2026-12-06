//! The dashboard build, read from a directory when Core starts.
use axum::Router;
use std::{io, path::Path};
use waymark::management::Core;

pub(crate) fn router(core: Core, directory: &Path) -> io::Result<Router> {
    let api = waymark::management::http::router(core.clone());
    waymark::management::http::frontend_from_directory(core, api, directory).map_err(|error| {
        io::Error::other(format!(
            "could not load the dashboard from WAYMARK_DASHBOARD_DIR {}: {error}",
            directory.display()
        ))
    })
}
