// Round-robin Proof-of-Authority engine.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// Each block height is assigned to exactly one authority from
// `Genesis.authorities`, cycling by `height % len`. Only that authority
// may produce a valid block for that height. The authority signs the
// block's header hash (checked by `Block::verify_signature`).
//
// This is deliberately the simplest PoA shape; a future BFT engine can
// implement `ConsensusEngine` and drop in as a replacement.

use ddns_chain::{Block, Genesis};
use ddns_crypto::PublicKey;

use crate::engine::ConsensusEngine;
use crate::error::ConsensusError;

#[derive(Default)]
pub struct PoaEngine;

impl PoaEngine {
    pub fn new() -> Self {
        PoaEngine
    }
}

impl ConsensusEngine for PoaEngine {
    fn proposer_at(
        &self,
        genesis: &Genesis,
        height: u64,
    ) -> Result<PublicKey, ConsensusError> {
        if genesis.authorities.is_empty() {
            return Err(ConsensusError::NoAuthorities);
        }
        // Block 1 is produced by authorities[0], 2 by [1], etc.
        let idx = ((height.saturating_sub(1)) as usize) % genesis.authorities.len();
        Ok(genesis.authorities[idx])
    }

    fn validate_proposer(
        &self,
        genesis: &Genesis,
        block: &Block,
    ) -> Result<(), ConsensusError> {
        if !genesis.is_authority(&block.header.proposer) {
            return Err(ConsensusError::NotAuthority);
        }
        let expected = self.proposer_at(genesis, block.header.height)?;
        if expected != block.header.proposer {
            return Err(ConsensusError::WrongProposer {
                height: block.header.height,
                expected: expected.to_hex(),
                got: block.header.proposer.to_hex(),
            });
        }
        // Signature over header hash.
        block.verify_signature()?;
        block.verify_tx_root()?;
        Ok(())
    }
}
