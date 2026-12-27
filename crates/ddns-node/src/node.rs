// Node: composes blockchain + p2p + mempool and runs the main loop.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use ddns_chain::{Genesis, SledState, StateView};
use ddns_consensus::{Blockchain, ConsensusEngine, PoaEngine};
use ddns_crypto::KeyPair;
use ddns_p2p::{Network, NetworkMessage, TcpGossip};

use crate::config::NodeConfig;
use crate::mempool::Mempool;

pub struct Node {
    pub config: NodeConfig,
    pub key: KeyPair,
    pub chain: Arc<Blockchain<SledState, PoaEngine>>,
    pub net: Arc<TcpGossip>,
    pub mempool: Arc<Mempool>,
}

impl Node {
    pub fn new(config: NodeConfig, genesis: Genesis, key: KeyPair) -> Result<Self> {
        std::fs::create_dir_all(&config.data_dir)?;
        let state = SledState::open(config.data_dir.join("state"))?;
        let chain = Arc::new(Blockchain::new(genesis.clone(), state, PoaEngine::new())?);
        let net = Arc::new(TcpGossip::new(genesis.chain_id.clone(), config.p2p_listen));
        let mempool = Arc::new(Mempool::new(16_384));
        Ok(Node { config, key, chain, net, mempool })
    }

    /// Expose a read-only view of chain state (for the DNS resolver).
    pub fn state_view(&self) -> Arc<Blockchain<SledState, PoaEngine>> {
        self.chain.clone()
    }

    /// Submit a locally-authored tx: enqueue in mempool and broadcast.
    pub async fn submit_local_tx(&self, stx: ddns_chain::SignedTx) -> Result<()> {
        if self.mempool.insert(stx.clone()) {
            self.net.broadcast(NetworkMessage::Tx(stx)).await?;
        }
        Ok(())
    }

    /// Start networking + background loops. Returns once tasks are
    /// spawned; the tasks themselves run until the runtime stops.
    pub async fn start(self: Arc<Self>) -> Result<()> {
        self.net.start().await?;
        for addr in &self.config.bootnodes {
            if let Err(e) = self.net.connect(*addr).await {
                warn!(peer = %addr, error = %e, "bootnode dial failed");
            }
        }

        // Task 1: consume inbound gossip.
        {
            let this = self.clone();
            let inbound = Arc::new(Mutex::new(self.net.inbound()));
            tokio::spawn(async move {
                loop {
                    let msg = {
                        let mut guard = inbound.lock().await;
                        guard.recv().await
                    };
                    match msg {
                        Some(NetworkMessage::Tx(stx)) => {
                            let accepted = this.mempool.insert(stx);
                            debug!(accepted, "gossip tx");
                        }
                        Some(NetworkMessage::Block(block)) => {
                            match this.chain.apply_block(&block) {
                                Ok(()) => info!(
                                    height = block.header.height,
                                    "applied gossip block"
                                ),
                                Err(e) => warn!(error = %e, "reject gossip block"),
                            }
                        }
                        Some(NetworkMessage::Hello { chain_id }) => {
                            debug!(chain_id, "peer hello");
                        }
                        None => break,
                    }
                }
            });
        }

        // Task 2: block producer. Each tick, if this node is the current
        // proposer and there are txs (or we're just keeping liveness),
        // produce and broadcast a block.
        {
            let this = self.clone();
            tokio::spawn(async move {
                let interval = Duration::from_millis(this.config.block_interval_ms);
                loop {
                    tokio::time::sleep(interval).await;
                    if let Err(e) = this.maybe_produce_block().await {
                        warn!(error = %e, "block production failed");
                    }
                }
            });
        }

        info!(
            listen = %self.config.p2p_listen,
            data   = %self.config.data_dir.display(),
            pubkey = %self.key.public().to_hex(),
            "r-ddns node started",
        );
        Ok(())
    }

    async fn maybe_produce_block(&self) -> Result<()> {
        let next_height = self.chain.head_height() + 1;
        let proposer = self
            .chain
            .engine
            .proposer_at(&self.chain.genesis, next_height)?;
        if proposer != self.key.public() {
            return Ok(());
        }
        if self.mempool.is_empty() {
            return Ok(()); // skip empty blocks; liveness not required for DNS
        }
        let txs = self.mempool.drain(self.config.max_txs_per_block);
        let n = txs.len();
        let block = self
            .chain
            .produce_block(txs, chrono::Utc::now().timestamp_millis(), &self.key)?;
        info!(height = block.header.height, txs = n, "produced block");
        self.net.broadcast(NetworkMessage::Block(block)).await?;
        Ok(())
    }

    /// Diagnostic snapshot.
    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({
            "author":        "Maifee Ul Asad <maifeeulasad@gmail.com>",
            "chain_id":      self.chain.genesis.chain_id,
            "head_height":   self.chain.head_height(),
            "head_hash":     self.chain.head_hash().to_hex(),
            "peer_count":    self.net.peer_count(),
            "mempool_len":   self.mempool.len(),
            "pubkey":        self.key.public().to_hex(),
            "p2p_listen":    self.config.p2p_listen.to_string(),
            "registries":    self.chain.state.list_registries().map(|v| v.len()).unwrap_or(0),
        })
    }
}
