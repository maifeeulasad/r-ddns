// ddns-crypto error types.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key material: {0}")]
    InvalidKey(String),

    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    #[error("hex decode error: {0}")]
    HexDecode(#[from] hex::FromHexError),

    #[error("signature verification failed")]
    VerificationFailed,
}
