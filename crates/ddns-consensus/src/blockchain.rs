// Blockchain driver: ties Genesis + State + Engine together.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// Responsibilities:
//   - Track head (height + hash) in memory.
//   - Validate incoming blocks via the consensus engine and the chain's
//     state transition.
//   - Produce new blocks when this node is the current proposer.
//
// The driver is generic over `StateMut` and `ConsensusEngine`, so the
// same orchestration code runs on-disk (SledState) or in-memory (MemState),
// under any pluggable engine.

use std::sync::Mutex;

use ddns_chain::{Block, Genesis, SignedTx, StateMut, StateTransition};
use ddns_crypto::{Hash, Signer};

use crate::engine::ConsensusEngine;
use crate::error::ConsensusError;

pub struct Head {
    pub height: u64,
    pub hash: Hash,
    pub timestamp_ms: i64,
}

pub struct Blockchain<S: StateMut, E: ConsensusEngine> {
    pub genesis: Genesis,
    pub state: S,
    pub engine: E,
    head: Mutex<Head>,
}

impl<S: StateMut, E: ConsensusEngine> Blockchain<S, E> {
    /// Create a fresh blockchain whose head is the genesis hash at height 0.
    pub fn new(genesis: Genesis, state: S, engine: E) -> Result<Self, ConsensusError> {
        let head = Head {
            height: 0,
            hash: genesis.hash()?,
            timestamp_ms: genesis.timestamp_ms,
        };
        Ok(Blockchain {
            genesis,
            state,
            engine,
            head: Mutex::new(head),
        })
    }

    pub fn head_height(&self) -> u64 {
        self.head.lock().unwrap().height
    }

    pub fn head_hash(&self) -> Hash {
        self.head.lock().unwrap().hash
    }

    pub fn head_timestamp_ms(&self) -> i64 {
        self.head.lock().unwrap().timestamp_ms
    }

    /// Validate and apply a block produced by the current proposer.
    pub fn apply_block(&self, block: &Block) -> Result<(), ConsensusError> {
        // Header-level consensus checks.
        self.engine.validate_proposer(&self.genesis, block)?;

        // Chain-link checks.
        let head = self.head.lock().unwrap();
        let expected_height = head.height + 1;
        if block.header.height != expected_height {
            return Err(ConsensusError::BadHeight {
                expected: expected_height,
                got: block.header.height,
            });
        }
        if block.header.prev_hash != head.hash {
            return Err(ConsensusError::BadPrevHash {
                height: block.header.height,
            });
        }
        if block.header.timestamp_ms < head.timestamp_ms {
            return Err(ConsensusError::NonMonotonicTimestamp {
                height: block.header.height,
                head_ms: head.timestamp_ms,
                got_ms: block.header.timestamp_ms,
            });
        }
        drop(head);

        // Apply every tx through the chain's authorization rules.
        let tr = StateTransition::new(&self.state, &self.genesis, block.header.height);
        for stx in &block.txs {
            tr.apply(stx)?;
        }

        // Verify declared state_root matches reality after application.
        let got_root = self.state.state_root()?;
        if got_root != block.header.state_root {
            return Err(ConsensusError::BadStateRoot {
                height: block.header.height,
            });
        }

        self.state.commit()?;

        let hash = block.hash()?;
        let mut head = self.head.lock().unwrap();
        head.height = block.header.height;
        head.hash = hash;
        head.timestamp_ms = block.header.timestamp_ms;
        Ok(())
    }

    /// Produce and apply a new block signed by `proposer`.
    /// The caller is responsible for invoking this only when
    /// `proposer`'s key matches `engine.proposer_at(next_height)`.
    pub fn produce_block<P: Signer>(
        &self,
        txs: Vec<SignedTx>,
        timestamp_ms: i64,
        proposer: &P,
    ) -> Result<Block, ConsensusError> {
        let (height, prev_hash, head_ts) = {
            let head = self.head.lock().unwrap();
            (head.height + 1, head.hash, head.timestamp_ms)
        };
        if timestamp_ms < head_ts {
            return Err(ConsensusError::NonMonotonicTimestamp {
                height,
                head_ms: head_ts,
                got_ms: timestamp_ms,
            });
        }

        // Dry-run: apply txs to state, compute root, build block.
        let tr = StateTransition::new(&self.state, &self.genesis, height);
        for stx in &txs {
            tr.apply(stx)?;
        }
        let state_root = self.state.state_root()?;
        self.state.commit()?;

        let block = Block::build(height, prev_hash, timestamp_ms, state_root, txs, proposer)?;

        // Consensus-check our own block before advancing head.
        self.engine.validate_proposer(&self.genesis, &block)?;

        let hash = block.hash()?;
        let mut head = self.head.lock().unwrap();
        head.height = height;
        head.hash = hash;
        head.timestamp_ms = timestamp_ms;
        Ok(block)
    }
}
