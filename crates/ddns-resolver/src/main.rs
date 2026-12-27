// ddns-resolver binary: runs DNS alongside an in-process ddns-node.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;

use ddns_chain::Genesis;
use ddns_crypto::KeyPair;
use ddns_node::{Node, NodeConfig};
use ddns_resolver::{ChainResolver, DnsServer};

#[derive(Parser)]
#[command(name = "ddns-resolver", version)]
#[command(author = "Maifee Ul Asad <maifeeulasad@gmail.com>")]
#[command(about = "r-ddns: DNS server backed by on-chain state")]
struct Cli {
    #[arg(long)]
    genesis: PathBuf,

    #[arg(long)]
    key: PathBuf,

    #[arg(long, default_value = "./data")]
    data: PathBuf,

    #[arg(long, default_value = "0.0.0.0:17123")]
    p2p: SocketAddr,

    #[arg(long)]
    bootnode: Vec<SocketAddr>,

    /// DNS listen address; use "127.0.0.1:5353" to avoid needing root.
    #[arg(long, default_value = "127.0.0.1:5353")]
    dns: SocketAddr,

    /// Upstream DNS server for non-chain queries. If omitted, the
    /// resolver is chain-only and returns NXDOMAIN for anything not
    /// registered on-chain — which is UNSAFE for use as a system
    /// resolver. For system-DNS replacement, always set this.
    #[arg(long)]
    upstream: Option<SocketAddr>,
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

    let genesis: Genesis = serde_json::from_slice(
        &std::fs::read(&cli.genesis).context("read genesis")?,
    )
    .context("parse genesis")?;

    let seed = std::fs::read_to_string(&cli.key).context("read key")?;
    let key =
        KeyPair::from_seed_hex(seed.trim()).map_err(|e| anyhow::anyhow!("key: {e}"))?;

    let cfg = NodeConfig {
        data_dir: cli.data,
        p2p_listen: cli.p2p,
        bootnodes: cli.bootnode,
        block_interval_ms: 1_000,
        max_txs_per_block: 1024,
    };

    let node = Arc::new(Node::new(cfg, genesis, key)?);
    node.clone().start().await?;

    let resolver = Arc::new(ChainResolver::new(node.state_view()));
    let mut dns = DnsServer::new(cli.dns, resolver);
    if let Some(up) = cli.upstream {
        dns = dns.with_upstream(up);
        tracing::info!(upstream = %up, "dns upstream fallback enabled");
    } else {
        tracing::warn!(
            "no --upstream set: non-chain queries will return NXDOMAIN. \
             Do NOT point /etc/resolv.conf at this server without --upstream."
        );
    }

    tokio::spawn(async move {
        if let Err(e) = dns.run().await {
            tracing::error!(error = %e, "dns server exited");
        }
    });

    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        tracing::info!(status = %node.status(), "heartbeat");
    }
}
