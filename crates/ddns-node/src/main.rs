// ddns-node binary entry point.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// Reads a genesis JSON file and a seed hex file, builds a Node, and runs
// it until Ctrl-C.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;

use ddns_chain::Genesis;
use ddns_crypto::KeyPair;
use ddns_node::{Node, NodeConfig};

#[derive(Parser)]
#[command(name = "ddns-node", version)]
#[command(author = "Maifee Ul Asad <maifeeulasad@gmail.com>")]
#[command(about = "r-ddns node: chain + p2p gossip + block production")]
struct Cli {
    /// Path to genesis JSON (admins + authorities + chain_id).
    #[arg(long)]
    genesis: PathBuf,

    /// Path to a file containing a 32-byte hex-encoded ed25519 seed.
    #[arg(long)]
    key: PathBuf,

    /// On-disk state directory.
    #[arg(long, default_value = "./data")]
    data: PathBuf,

    /// Listen address for the gossip overlay.
    #[arg(long, default_value = "0.0.0.0:17123")]
    p2p: SocketAddr,

    /// Peers to dial on startup.
    #[arg(long)]
    bootnode: Vec<SocketAddr>,

    /// Block interval (ms).
    #[arg(long, default_value_t = 1000)]
    block_interval_ms: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let genesis_bytes = std::fs::read(&cli.genesis)
        .with_context(|| format!("read genesis at {}", cli.genesis.display()))?;
    let genesis: Genesis =
        serde_json::from_slice(&genesis_bytes).context("parse genesis JSON")?;

    let seed_hex = std::fs::read_to_string(&cli.key)
        .with_context(|| format!("read key at {}", cli.key.display()))?;
    let key = KeyPair::from_seed_hex(seed_hex.trim())
        .map_err(|e| anyhow::anyhow!("key: {e}"))?;

    let cfg = NodeConfig {
        data_dir: cli.data,
        p2p_listen: cli.p2p,
        bootnodes: cli.bootnode,
        block_interval_ms: cli.block_interval_ms,
        max_txs_per_block: 1024,
    };

    let node = Arc::new(Node::new(cfg, genesis, key)?);
    node.clone().start().await?;

    // Periodic status print and liveness loop.
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        tracing::info!(status = %node.status(), "heartbeat");
    }
}
