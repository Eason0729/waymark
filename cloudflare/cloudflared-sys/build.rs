use std::{
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Inputs Cargo passes to this build script, shared by every build step.
struct BuildEnvironment {
    go: OsString,
    root: PathBuf,
    out: PathBuf,
}

impl BuildEnvironment {
    fn from_cargo() -> Self {
        Self {
            go: env::var_os("GO").unwrap_or_else(|| "go".into()),
            root: PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest dir")),
            out: PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")),
        }
    }

    /// Configures Go with its build cache and scratch files inside Cargo's build output directory.
    fn go_command(&self) -> Command {
        let mut command = Command::new(&self.go);
        command
            .env("GOWORK", "off")
            .env("GOCACHE", self.out.join("go-cache"))
            .env("GOTMPDIR", self.out.join("tmp"))
            .env("TMPDIR", self.out.join("tmp"))
            .current_dir(self.root.join("go"));
        command
    }
}

fn run(command: &mut Command, operation: &str) {
    let status = command
        .status()
        .unwrap_or_else(|e| panic!("{operation}: {e}"));
    assert!(status.success(), "{operation} failed: {status}");
}

fn copy_tree(source: &Path, destination: &Path) {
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
    declare_rerun_triggers();
    let arch = go_arch();
    let build = BuildEnvironment::from_cargo();
    fs::create_dir_all(build.out.join("tmp")).expect("create build-local temporary directory");
    let staged = stage_cloudflared_module(&build);
    patch_cloudflared(&build, &staged);
    let modfile = write_staged_modfile(&build, &staged);
    if env::var_os("WAYMARK_GO_TEST").is_some() {
        test_go_connector(&build, &modfile);
    }
    build_c_archive(&build, arch, &modfile);
    generate_bindings(&build);
    link_c_archive(&build);
}

fn declare_rerun_triggers() {
    for input in [
        "include/waymark_cloudflared.h",
        "go",
        "patches/observer.patch",
        "patches/http2_websocket_url.patch",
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
}

/// The Go architecture name for Cargo's target.
fn go_arch() -> &'static str {
    let target = env::var("TARGET").expect("TARGET");
    match target.as_str() {
        "x86_64-unknown-linux-gnu" => "amd64",
        "aarch64-unknown-linux-gnu" => "arm64",
        _ => {
            panic!("cloudflared-sys supports Linux GNU x86_64/aarch64; unsupported target {target}")
        }
    }
}

/// Download the pinned cloudflared module and copy it to a writable directory.
/// Go forbids overlays inside its immutable module cache. Stage only this
/// pinned module under OUT_DIR; dependencies remain in the normal cache.
fn stage_cloudflared_module(build: &BuildEnvironment) -> PathBuf {
    run(
        build
            .go_command()
            .args(["mod", "download", "github.com/cloudflare/cloudflared"]),
        "download pinned cloudflared module",
    );
    let module = build
        .go_command()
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
    let staged = build.out.join("cloudflared-source");
    copy_tree(&module_dir, &staged);
    staged
}

/// Apply Waymark's patches to the staged cloudflared module.
fn patch_cloudflared(build: &BuildEnvironment, staged: &Path) {
    apply_patch(
        build,
        staged,
        "connection/observer.go",
        "patches/observer.patch",
        "observer.go",
        "apply pinned observer lifetime patch",
    );
    apply_patch(
        build,
        staged,
        "connection/http2.go",
        "patches/http2_websocket_url.patch",
        "http2.go",
        "apply HTTP/2 WebSocket URL patch",
    );
}

fn apply_patch(
    build: &BuildEnvironment,
    staged: &Path,
    target_relpath: &str,
    patch_relpath: &str,
    scratch_name: &str,
    operation: &str,
) {
    let source = staged.join(target_relpath);
    let patched = build.out.join(scratch_name);
    run(
        Command::new("patch")
            .env("TMPDIR", build.out.join("tmp"))
            .arg("--silent")
            .arg("--output")
            .arg(&patched)
            .arg(&source)
            .arg(build.root.join(patch_relpath)),
        operation,
    );
    fs::copy(&patched, &source).expect(operation);
}

/// Write a module file that replaces cloudflared with the staged copy, plus its lockfile.
fn write_staged_modfile(build: &BuildEnvironment, staged: &Path) -> PathBuf {
    let modfile = build.out.join("waymark.mod");
    let mut manifest =
        fs::read_to_string(build.root.join("go/go.mod")).expect("read locked Go module");
    manifest.push_str(&format!(
        "\nreplace github.com/cloudflare/cloudflared => {}\n",
        staged.display()
    ));
    fs::write(&modfile, manifest).expect("write staged Go module");
    fs::copy(build.root.join("go/go.sum"), modfile.with_extension("sum"))
        .expect("stage Go lockfile");
    modfile
}

fn test_go_connector(build: &BuildEnvironment, modfile: &Path) {
    run(
        build
            .go_command()
            .args(["test", "-race", "-mod=readonly", "-modfile"])
            .arg(modfile)
            .arg("./..."),
        "test Go connector lifecycle with the production observer patch",
    );
}

fn build_c_archive(build: &BuildEnvironment, arch: &str, modfile: &Path) {
    let compiler = cc::Build::new().cargo_metadata(false).get_compiler();
    let mut command = build.go_command();
    command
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
        .arg(modfile)
        .arg("-o")
        .arg(build.out.join("libwaymark_cloudflared.a"));
    // Cargo's release profile disables debug information; Go otherwise keeps its full DWARF.
    if env::var("DEBUG").as_deref() == Ok("false") {
        command.arg("-ldflags=-w");
    }
    command.arg(".");
    run(&mut command, "build embedded cloudflared C archive");
}

fn generate_bindings(build: &BuildEnvironment) {
    bindgen::Builder::default()
        .formatter(bindgen::Formatter::None)
        .header("include/waymark_cloudflared.h")
        .allowlist_function("wm_tunnel_.*")
        .allowlist_type("wm_.*")
        .allowlist_var("WM_.*")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()
        .expect("generate tunnel Rust bindings; install libclang")
        .write_to_file(build.out.join("bindings.rs"))
        .expect("write tunnel Rust bindings");
}

fn link_c_archive(build: &BuildEnvironment) {
    println!("cargo:rustc-link-search=native={}", build.out.display());
    println!("cargo:rustc-link-lib=static=waymark_cloudflared");
    for library in ["pthread", "dl", "m", "resolv"] {
        println!("cargo:rustc-link-lib={library}");
    }
}
