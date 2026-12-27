// Canonical byte encoding for anything that needs to be hashed or signed.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// We use bincode in its default configuration as a single, deterministic
// byte representation for signing/hashing. The actual wire format may
// later differ (e.g. JSON-RPC); this module is for cryptographic framing.

use serde::Serialize;

use crate::error::ChainError;

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, ChainError> {
    bincode::serialize(value).map_err(|e| ChainError::Codec(e.to_string()))
}

pub fn decode<'de, T: serde::Deserialize<'de>>(bytes: &'de [u8]) -> Result<T, ChainError> {
    bincode::deserialize(bytes).map_err(|e| ChainError::Codec(e.to_string()))
}
