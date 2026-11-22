fn main() -> Result<(), Box<dyn std::error::Error>> {
    // rust-embed-for-web generates byte literals for Core's dashboard; Cargo must also track added and changed assets.
    println!("cargo:rerun-if-changed=target/dashboard/dist");
    let schema = "proto/waymark/interconnect/v1/interconnect.proto";
    println!("cargo:rerun-if-changed={schema}");
    let mut generator = tonic_prost_build::configure().build_transport(false);
    for message in ["Tunnel", "Route", "User"] {
        generator = generator.type_attribute(
            format!(".waymark.interconnect.v1.{message}"),
            "#[derive(serde::Serialize, serde::Deserialize)]",
        );
    }
    generator.compile_protos(&[schema], &["proto"])?;
    Ok(())
}
