// ddns-resolver binary: runs DNS alongside an in-process ddns-node.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;

use ddns_chain::{registry::RegistryId, DnsRecord, Genesis, SignedTx, Transaction};
use ddns_crypto::{Address, KeyPair};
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

    /// Seed one or more records at startup, acting as admin. Requires
    /// this node to be an admin & authority in the given genesis.
    ///
    /// Format (type optional, defaults to A):
    ///   NAME=VALUE                → A record,     e.g. example.com=1.2.3.4
    ///   A:NAME=IP                 → A record
    ///   AAAA:NAME=IPV6            → AAAA record,  e.g. AAAA:example.com=2001:db8::1
    ///   CNAME:NAME=TARGET         → CNAME record, e.g. CNAME:www.example.com=example.com
    ///   TXT:NAME=TEXT             → TXT record,   e.g. TXT:example.com=v=spf1
    #[arg(long)]
    bootstrap: Vec<String>,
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

    if !cli.bootstrap.is_empty() {
        seed_bootstrap(&node, &cli.bootstrap).await?;
    }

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

/// Register each `domain=ip` pair under a local admin-owned registry.
/// Only used for self-contained single-VM demos.
async fn seed_bootstrap(node: &Node, pairs: &[String]) -> Result<()> {
    let admin_addr = Address::from_public_key(&node.key.public());
    let registry_id = RegistryId::new(admin_addr);

    // Idempotent: skip CreateRegistry if it already exists on-chain
    // (e.g. across restarts of this VM demo).
    let existing = node
        .chain
        .state
        .list_registries()
        .map_err(|e| anyhow::anyhow!("state: {e}"))?;
    if !existing.iter().any(|r| r.id == registry_id) {
        let tx = SignedTx::sign(
            Transaction::CreateRegistry { owner: admin_addr, nonce: 0 },
            &node.key,
        )
        .map_err(|e| anyhow::anyhow!("sign: {e}"))?;
        node.submit_local_tx(tx).await?;
    }

    for (idx, raw) in pairs.iter().enumerate() {
        let parsed = match parse_bootstrap_entry(raw) {
            Some(p) => p,
            None => {
                tracing::warn!(raw, "bootstrap entry malformed - skipping");
                continue;
            }
        };
        let nonce = 1 + idx as u64;
        let tx = match parsed {
            BootstrapEntry::ARecord { domain, ip } => SignedTx::sign(
                Transaction::RegisterDomain {
                    registry: registry_id,
                    domain: domain.clone(),
                    ip: ip.clone(),
                    nonce,
                },
                &node.key,
            )
            .map_err(|e| anyhow::anyhow!("sign: {e}"))?,
            BootstrapEntry::Typed { name, record } => SignedTx::sign(
                Transaction::RegisterRecord {
                    registry: registry_id,
                    name: name.clone(),
                    record: record.clone(),
                    nonce,
                },
                &node.key,
            )
            .map_err(|e| anyhow::anyhow!("sign: {e}"))?,
        };
        node.submit_local_tx(tx).await?;
        tracing::info!(entry = raw, "bootstrap register queued");
    }
    Ok(())
}

enum BootstrapEntry {
    ARecord { domain: String, ip: String },
    Typed { name: String, record: DnsRecord },
}

/// Parse a bootstrap entry. Accepts either `name=value` (implicit A)
/// or `KIND:name=value` where KIND ∈ {A, AAAA, CNAME, TXT}.
fn parse_bootstrap_entry(raw: &str) -> Option<BootstrapEntry> {
    // Split kind-prefix, carefully — `TXT:` must be at the very start
    // and separated by ':' with no space.
    let (kind, rest) = match raw.split_once(':') {
        Some((maybe_kind, rest))
            if matches!(
                maybe_kind.to_ascii_uppercase().as_str(),
                "A" | "AAAA" | "CNAME" | "TXT"
            ) =>
        {
            (Some(maybe_kind.to_ascii_uppercase()), rest)
        }
        _ => (None, raw),
    };
    let (name, value) = rest.split_once('=')?;
    let name = name.trim().to_string();
    let value = value.to_string();
    if name.is_empty() {
        return None;
    }
    match kind.as_deref() {
        None | Some("A") => Some(BootstrapEntry::ARecord {
            domain: name,
            ip: value,
        }),
        Some("AAAA") => Some(BootstrapEntry::Typed {
            name,
            record: DnsRecord::Aaaa(value),
        }),
        Some("CNAME") => Some(BootstrapEntry::Typed {
            name,
            record: DnsRecord::Cname(value),
        }),
        Some("TXT") => Some(BootstrapEntry::Typed {
            name,
            record: DnsRecord::Txt(value),
        }),
        _ => None,
    }
}

// trait import used above
use ddns_chain::StateView;
