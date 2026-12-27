// Node configuration.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use std::net::SocketAddr;
use std::path::PathBuf;

use ddns_chain::Genesis;
use ddns_crypto::KeyPair;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Where SledState lives on disk.
    pub data_dir: PathBuf,
    /// TCP address for the gossip overlay.
    pub p2p_listen: SocketAddr,
    /// Peers to dial on startup.
    pub bootnodes: Vec<SocketAddr>,
    /// Target block interval (ms). The current proposer produces at most
    /// one block per interval.
    pub block_interval_ms: u64,
    /// Maximum tx count per block.
    pub max_txs_per_block: usize,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            data_dir: PathBuf::from("./data"),
            p2p_listen: "0.0.0.0:17123".parse().unwrap(),
            bootnodes: Vec::new(),
            block_interval_ms: 1_000,
            max_txs_per_block: 1024,
        }
    }
}

/// Loaded startup bundle: config + genesis + this node's key.
pub struct NodeStartup {
    pub config: NodeConfig,
    pub genesis: Genesis,
    pub key: KeyPair,
}
