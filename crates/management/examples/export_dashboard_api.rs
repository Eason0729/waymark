fn main() -> Result<(), Box<dyn std::error::Error>> {
    let destination = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/dashboard/openapi.json");
    std::fs::create_dir_all(destination.parent().expect("output directory"))?;
    std::fs::write(
        destination,
        waymark_management::http::openapi::document().to_pretty_json()?,
    )?;
    Ok(())
}
