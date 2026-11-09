fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schema = "proto/waymark/interconnect/v1/interconnect.proto";
    println!("cargo:rerun-if-changed={schema}");
    let mut generator = tonic_prost_build::configure().build_transport(false);
    for message in [
        "Tunnel",
        "Route",
        "AddRouteRequest",
        "UpdateRouteRequest",
        "User",
    ] {
        generator = generator.type_attribute(
            format!(".waymark.interconnect.v1.{message}"),
            "#[derive(serde::Serialize, serde::Deserialize)]",
        );
    }
    generator
        .type_attribute(
            ".waymark.interconnect.v1.Route",
            "#[derive(utoipa::ToSchema)]",
        )
        .compile_protos(&[schema], &["proto"])?;
    Ok(())
}
