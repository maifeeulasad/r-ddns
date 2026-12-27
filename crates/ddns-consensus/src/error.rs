// Consensus errors.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use ddns_chain::ChainError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConsensusError {
    #[error("chain: {0}")]
    Chain(#[from] ChainError),

    #[error("empty authority set in genesis")]
    NoAuthorities,

    #[error("block proposer is not an authority")]
    NotAuthority,

    #[error("wrong proposer for height {height}: expected {expected}, got {got}")]
    WrongProposer { height: u64, expected: String, got: String },

    #[error("height mismatch: expected {expected}, got {got}")]
    BadHeight { expected: u64, got: u64 },

    #[error("prev_hash mismatch at height {height}")]
    BadPrevHash { height: u64 },

    #[error("state_root mismatch at height {height}")]
    BadStateRoot { height: u64 },

    #[error("block timestamp went backwards at height {height}: head={head_ms}, got={got_ms}")]
    NonMonotonicTimestamp {
        height: u64,
        head_ms: i64,
        got_ms: i64,
    },
}
