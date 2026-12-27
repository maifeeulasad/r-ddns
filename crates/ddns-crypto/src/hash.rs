// Hashing abstractions.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// OOP note: `Hasher` is the interface; `Sha256Hasher` is the default
// implementation. Downstream code depends on the trait, not the impl,
// so the hash function can be swapped without rewriting consumers.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// Fixed-size 32-byte hash output used throughout the system.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub const ZERO: Hash = Hash([0u8; 32]);

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({})", self.to_hex())
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Interface for anything that can produce a `Hash` from bytes.
pub trait Hasher {
    fn hash(&self, bytes: &[u8]) -> Hash;
}

/// SHA-256 backed `Hasher`.
pub struct Sha256Hasher;

impl Hasher for Sha256Hasher {
    fn hash(&self, bytes: &[u8]) -> Hash {
        let mut h = Sha256::new();
        h.update(bytes);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        Hash(arr)
    }
}

/// Convenience free function for the default hasher.
pub fn sha256(bytes: &[u8]) -> Hash {
    Sha256Hasher.hash(bytes)
}
