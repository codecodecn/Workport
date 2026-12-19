mod cli;
mod commands;
mod serve;
mod state;

use clap::Parser;

#[tokio::main]
async fn main() {
    let parsed = cli::Cli::parse();

    let default_filter = format!(
        "workport_core={},workport={}",
        parsed.log_level, parsed.log_level
    );
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| default_filter.into()),
        )
        .with_target(false)
        .init();

    if let Err(err) = cli::run(parsed).await {
        eprintln!("Error: {err:#}");
        std::process::exit(1);
    }
}
