// ConsensusEngine trait.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use ddns_chain::{Block, Genesis};
use ddns_crypto::PublicKey;

use crate::error::ConsensusError;

/// Interface for a consensus engine.
///
/// An engine knows how to:
///  * pick the expected proposer for a given block height,
///  * validate that a candidate block was produced by that proposer, with
///    the correct signature, under the authority rules.
pub trait ConsensusEngine: Send + Sync {
    /// Expected proposer public key at `height` (block 1 is the first
    /// post-genesis block).
    fn proposer_at(&self, genesis: &Genesis, height: u64)
        -> Result<PublicKey, ConsensusError>;

    /// Validate proposer identity + signature of a candidate block.
    /// Does not touch chain state — only header-level consensus rules.
    fn validate_proposer(
        &self,
        genesis: &Genesis,
        block: &Block,
    ) -> Result<(), ConsensusError>;
}
