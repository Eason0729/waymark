#[tokio::main]
async fn main() -> std::process::ExitCode {
    waymark_cli::run("devkit").await
}
