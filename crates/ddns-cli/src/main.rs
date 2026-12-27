// ddns CLI entry point.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use anyhow::Result;
use clap::Parser;

mod cmd;

#[derive(Parser)]
#[command(name = "ddns", about = "r-ddns: Rust distributed DNS")]
#[command(version)]
#[command(author = "Maifee Ul Asad <maifeeulasad@gmail.com>")]
struct Cli {
    #[command(subcommand)]
    command: cmd::Command,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    cli.command.run()
}
