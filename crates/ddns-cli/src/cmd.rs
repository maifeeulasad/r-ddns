// CLI command tree.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use anyhow::{anyhow, Result};
use clap::Subcommand;
use serde_json::json;

use ddns_chain::{
    registry::RegistryId, Genesis, MemState, SignedTx, StateView, Transaction,
};
use ddns_consensus::{Blockchain, PoaEngine};
use ddns_crypto::{Address, KeyPair, PublicKey};

#[derive(Subcommand)]
pub enum Command {
    /// Generate a fresh ed25519 key pair and print it as JSON.
    Keygen,

    /// Print the address derived from a public key hex string.
    Address {
        /// Hex-encoded ed25519 public key.
        pubkey_hex: String,
    },

    /// Run a self-contained one-node devnet in memory and demonstrate
    /// the full admin + owner + resolver flow.
    DemoLocal,
}

impl Command {
    pub fn run(self) -> Result<()> {
        match self {
            Command::Keygen => keygen(),
            Command::Address { pubkey_hex } => address(&pubkey_hex),
            Command::DemoLocal => demo_local(),
        }
    }
}

fn keygen() -> Result<()> {
    let kp = KeyPair::generate();
    let pk = kp.public();
    let out = json!({
        "author":  "Maifee Ul Asad <maifeeulasad@gmail.com>",
        "seed_hex":   kp.seed_hex(),
        "pubkey_hex": pk.to_hex(),
        "address":    Address::from_public_key(&pk).to_hex(),
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn address(pubkey_hex: &str) -> Result<()> {
    let pk = PublicKey::from_hex(pubkey_hex).map_err(|e| anyhow!(e))?;
    println!("{}", Address::from_public_key(&pk));
    Ok(())
}

fn demo_local() -> Result<()> {
    tracing::info!("r-ddns local demo starting");

    let admin = KeyPair::generate();
    let owner = KeyPair::generate();
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);

    let genesis = Genesis::new("r-ddns-demo", chrono::Utc::now().timestamp_millis())
        .with_admin(admin.public())
        .with_authority(admin.public());

    let chain = Blockchain::new(genesis, MemState::new(), PoaEngine::new())
        .map_err(|e| anyhow!(e))?;

    // Block 1: admin deploys a registry for `owner`.
    let t1 = SignedTx::sign(
        Transaction::CreateRegistry { owner: owner_addr, nonce: 0 },
        &admin,
    )
    .map_err(|e| anyhow!(e))?;
    let b1 = chain
        .produce_block(vec![t1], now_ms(), &admin)
        .map_err(|e| anyhow!(e))?;
    tracing::info!(height = b1.header.height, "registry deployed");

    // Block 2: owner registers a domain.
    let t2 = SignedTx::sign(
        Transaction::RegisterDomain {
            registry: id,
            domain: "r-ddns.example".into(),
            ip: "10.0.0.42".into(),
            nonce: 0,
        },
        &owner,
    )
    .map_err(|e| anyhow!(e))?;
    let b2 = chain
        .produce_block(vec![t2], now_ms(), &admin)
        .map_err(|e| anyhow!(e))?;
    tracing::info!(height = b2.header.height, "domain registered");

    // Resolve.
    let ip = chain
        .state
        .get_domain(&id, "r-ddns.example")
        .map_err(|e| anyhow!(e))?
        .ok_or_else(|| anyhow!("domain not found after registration"))?;

    let out = json!({
        "author":        "Maifee Ul Asad <maifeeulasad@gmail.com>",
        "head_height":   chain.head_height(),
        "head_hash":     chain.head_hash().to_hex(),
        "registry":      id.to_string(),
        "domain":        "r-ddns.example",
        "resolved_ip":   ip,
        "note":          "In-memory single-node demo; identical flow runs across a PoA devnet.",
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
