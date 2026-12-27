// RegistryId: a stable identifier for a DomainRegistry.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use ddns_crypto::{Address, PublicKey};
use serde::{Deserialize, Serialize};
use std::fmt;

/// A registry is addressed by the `Address` of its owner's public key at
/// creation time. This mirrors the "factory deploys a registry under an
/// owner" pattern from the prior work, without needing a global counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RegistryId(pub Address);

impl RegistryId {
    pub fn new(owner: Address) -> Self {
        RegistryId(owner)
    }

    pub fn as_address(&self) -> &Address {
        &self.0
    }
}

impl fmt::Display for RegistryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "reg:{}", self.0)
    }
}

/// On-chain record for a deployed registry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryRecord {
    pub id: RegistryId,
    pub owner_pubkey: PublicKey,
    pub created_at_height: u64,
}

impl RegistryRecord {
    pub fn owner_address(&self) -> Address {
        Address::from_public_key(&self.owner_pubkey)
    }
}
