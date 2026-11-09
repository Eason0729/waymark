use std::{
    env,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Configures Go with its build cache and scratch files inside Cargo's build output directory.
fn go_command(go: &OsStr, root: &Path, out: &Path) -> Command {
    let mut command = Command::new(go);
    command
        .env("GOWORK", "off")
        .env("GOCACHE", out.join("go-cache"))
        .env("GOTMPDIR", out.join("tmp"))
        .env("TMPDIR", out.join("tmp"))
        .current_dir(root.join("go"));
    command
}

fn run(command: &mut Command, operation: &str) {
    let status = command
        .status()
        .unwrap_or_else(|e| panic!("{operation}: {e}"));
    assert!(status.success(), "{operation} failed: {status}");
}

fn copy_tree(source: &std::path::Path, destination: &std::path::Path) {
    fs::create_dir_all(destination).expect("create staged upstream source");
    for entry in fs::read_dir(source).expect("read upstream source") {
        let entry = entry.expect("upstream source entry");
        let target = destination.join(entry.file_name());
        if entry.file_type().expect("source type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            if target.exists() {
                fs::remove_file(&target).expect("replace staged source");
            }
            fs::write(target, fs::read(entry.path()).expect("read module source"))
                .expect("stage writable upstream source");
        }
    }
}

fn main() {
    for input in [
        "include/waymark_cloudflared.h",
        "go",
        "patches/observer.patch",
    ] {
        println!("cargo:rerun-if-changed={input}");
    }
    for variable in [
        "GO",
        "GOTOOLCHAIN",
        "GOPATH",
        "GOMODCACHE",
        "CC",
        "CGO_CFLAGS",
        "WAYMARK_GO_TEST",
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
    }
    let target = env::var("TARGET").expect("TARGET");
    let arch = match target.as_str() {
        "x86_64-unknown-linux-gnu" => "amd64",
        "aarch64-unknown-linux-gnu" => "arm64",
        _ => {
            panic!("cloudflared-sys supports Linux GNU x86_64/aarch64; unsupported target {target}")
        }
    };
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::create_dir_all(out.join("tmp")).expect("create build-local temporary directory");
    let go = env::var_os("GO").unwrap_or_else(|| "go".into());
    run(
        go_command(&go, &root, &out).args(["mod", "download", "github.com/cloudflare/cloudflared"]),
        "download pinned cloudflared module",
    );
    let module = go_command(&go, &root, &out)
        .args(["list", "-m", "-json", "github.com/cloudflare/cloudflared"])
        .output()
        .expect("locate pinned cloudflared module; install Go 1.27.3 or newer");
    assert!(
        module.status.success(),
        "go list failed: {}",
        String::from_utf8_lossy(&module.stderr)
    );
    let module: serde_json::Value = serde_json::from_slice(&module.stdout).expect("Go module JSON");
    let module_dir = PathBuf::from(
        module["Dir"]
            .as_str()
            .expect("run go mod download before an offline build"),
    );
    // Go forbids overlays inside its immutable module cache. Stage only this
    // pinned module under OUT_DIR; dependencies remain in the normal cache.
    let staged = out.join("cloudflared-source");
    copy_tree(&module_dir, &staged);
    let source = staged.join("connection/observer.go");
    let patched = out.join("observer.go");
    run(
        Command::new("patch")
            .env("TMPDIR", out.join("tmp"))
            .arg("--silent")
            .arg("--output")
            .arg(&patched)
            .arg(&source)
            .arg(root.join("patches/observer.patch")),
        "apply pinned observer lifetime patch",
    );
    fs::copy(&patched, &source).expect("install observer lifetime patch");
    let modfile = out.join("waymark.mod");
    let mut manifest = fs::read_to_string(root.join("go/go.mod")).expect("read locked Go module");
    manifest.push_str(&format!(
        "\nreplace github.com/cloudflare/cloudflared => {}\n",
        staged.display()
    ));
    fs::write(&modfile, manifest).expect("write staged Go module");
    fs::copy(root.join("go/go.sum"), modfile.with_extension("sum")).expect("stage Go lockfile");
    if env::var_os("WAYMARK_GO_TEST").is_some() {
        run(
            go_command(&go, &root, &out)
                .args(["test", "-race", "-mod=readonly", "-modfile"])
                .arg(&modfile)
                .arg("./..."),
            "test Go connector lifecycle with the production observer patch",
        );
    }
    let compiler = cc::Build::new().cargo_metadata(false).get_compiler();
    let mut build = go_command(&go, &root, &out);
    build
        .env("CGO_ENABLED", "1")
        .env("GOOS", "linux")
        .env("GOARCH", arch)
        .env("CC", compiler.path())
        .args([
            "build",
            "-mod=readonly",
            "-trimpath",
            "-buildvcs=false",
            "-buildmode=c-archive",
            "-modfile",
        ])
        .arg(&modfile)
        .arg("-o")
        .arg(out.join("libwaymark_cloudflared.a"))
        .arg(".");
    run(&mut build, "build embedded cloudflared C archive");
    bindgen::Builder::default()
        .formatter(bindgen::Formatter::None)
        .header("include/waymark_cloudflared.h")
        .allowlist_function("wm_tunnel_.*")
        .allowlist_type("wm_.*")
        .allowlist_var("WM_.*")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()
        .expect("generate tunnel Rust bindings; install libclang")
        .write_to_file(out.join("bindings.rs"))
        .expect("write tunnel Rust bindings");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=waymark_cloudflared");
    for library in ["pthread", "dl", "m", "resolv"] {
        println!("cargo:rustc-link-lib={library}");
    }
}
