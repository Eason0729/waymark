//! The dashboard build, compiled into Core.
use axum::{Router, body::Bytes};
use rust_embed_for_web::{EmbedableFile, RustEmbed};
use waymark::management::Core;

#[derive(RustEmbed)]
#[folder = "target/dashboard/dist/"]
// Only uncompressed responses are served. Do not store unused compressed copies.
#[gzip = false]
#[br = false]
// Allow debug builds (cargo check, clippy, IDE) to compile before the dashboard is built;
// release builds still require the built assets to exist.
#[cfg_attr(debug_assertions, allow_missing = true)]
struct Dashboard;

pub(crate) fn router(core: Core) -> Router {
    if Dashboard::get("index.html").is_none() {
        tracing::warn!(
            "embedded dashboard assets are missing; run `just dashboard-build` and rebuild core"
        );
    }
    let api = waymark::management::http::router(core.clone()).merge(waymark::interconnect::router(
        core.clone(),
        core.rate_limiter(),
    ));
    waymark::management::http::frontend(core, api, |path| {
        Dashboard::get(path).map(|file| Bytes::from_static(file.data()))
    })
}
