#[tokio::main]
async fn main() {
    if let Err(e) = agentcourier::cli::run().await {
        eprintln!("agentcourier: {e:#}");
        std::process::exit(1);
    }
}
