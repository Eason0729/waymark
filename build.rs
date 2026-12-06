fn main() -> Result<(), Box<dyn std::error::Error>> {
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
