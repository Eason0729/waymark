fn main() {
    // rust-embed-for-web generates byte literals; Cargo must also track added and changed assets.
    println!("cargo:rerun-if-changed=../../target/dashboard/dist");
}
