use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn collect(root: &Path, directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).expect("read dashboard assets") {
        let entry = entry.expect("dashboard asset");
        let kind = entry.file_type().expect("asset type");
        if kind.is_dir() {
            collect(root, &entry.path(), files);
        } else if kind.is_file() {
            files.push(entry.path().strip_prefix(root).unwrap().to_owned());
        } else {
            panic!("dashboard assets must be regular files");
        }
    }
}
fn main() {
    println!("cargo:rerun-if-env-changed=WAYMARK_DASHBOARD_BUILD_DIR");
    let root = env::var_os("WAYMARK_DASHBOARD_BUILD_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap())
                .join("../../target/dashboard/dist")
        });
    let root = root
        .canonicalize()
        .expect("dashboard build missing; run just dashboard-build before building Core");
    assert!(
        root.join("index.html").is_file(),
        "dashboard index missing; run just dashboard-build"
    );
    println!("cargo:rerun-if-changed={}", root.display());
    let mut files = Vec::new();
    collect(&root, &root, &mut files);
    files.sort();
    let mut code = String::from("pub(crate) const ASSETS: &[(&str, &str, &[u8])] = &[\n");
    for file in files {
        let path = format!("/{}", file.to_str().expect("UTF-8 asset path"));
        assert!(
            !path.contains(['{', '}', '\\', '?', '#', '%']),
            "unsupported asset route"
        );
        let mime = mime_guess::from_path(&file)
            .first_or_octet_stream()
            .to_string();
        code.push_str(&format!(
            "({path:?}, {mime:?}, include_bytes!({:?})),\n",
            root.join(file)
        ));
    }
    code.push_str("];\n");
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("assets.rs"),
        code,
    )
    .unwrap();
}
