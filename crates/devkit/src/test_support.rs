//! Helpers shared by Devkit's unit tests.
use std::path::Path;

/// A new directory under `target/d`, removed when dropped.
///
/// The system temporary directory may be memory-backed. The short, canonical
/// root keeps Unix socket paths within the `sun_path` limit.
pub(crate) fn scratch_directory() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/d");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::tempdir_in(root.canonicalize().unwrap()).unwrap()
}
