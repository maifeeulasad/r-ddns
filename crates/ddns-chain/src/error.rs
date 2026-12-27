// ddns-chain error type.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use ddns_crypto::CryptoError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),

    #[error("codec error: {0}")]
    Codec(String),

    #[error("unauthorized: tx {op} requires role {required:?}, signer is {actual:?}")]
    Unauthorized {
        op: &'static str,
        required: crate::role::Role,
        actual: crate::role::Role,
    },

    #[error("bad nonce for {signer}: expected {expected}, got {got}")]
    BadNonce {
        signer: String,
        expected: u64,
        got: u64,
    },

    #[error("invalid tx: {0}")]
    InvalidTx(String),

    #[error("invalid block: {0}")]
    InvalidBlock(String),

    #[error("invalid domain: {0}")]
    InvalidDomain(String),

    #[error("registry not found: {0}")]
    UnknownRegistry(String),

    #[error("state error: {0}")]
    State(String),
}
