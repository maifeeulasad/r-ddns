// Account/Registry addresses.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// An `Address` is a 20-byte truncation of SHA-256(public_key). It's a stable
// identifier that doesn't leak the full key, suitable for state keys and
// human-facing identifiers.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::error::CryptoError;
use crate::hash::sha256;
use crate::keys::PublicKey;

pub const ADDRESS_LEN: usize = 20;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Address(pub [u8; ADDRESS_LEN]);

impl Address {
    /// Derive an address from a public key.
    pub fn from_public_key(pk: &PublicKey) -> Self {
        let digest = sha256(&pk.0);
        let mut out = [0u8; ADDRESS_LEN];
        out.copy_from_slice(&digest.0[..ADDRESS_LEN]);
        Address(out)
    }

    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    pub fn from_hex(s: &str) -> Result<Self, CryptoError> {
        let trimmed = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(trimmed)?;
        if bytes.len() != ADDRESS_LEN {
            return Err(CryptoError::InvalidKey(format!(
                "address must be {} bytes, got {}",
                ADDRESS_LEN,
                bytes.len()
            )));
        }
        let mut arr = [0u8; ADDRESS_LEN];
        arr.copy_from_slice(&bytes);
        Ok(Address(arr))
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({})", self.to_hex())
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}
