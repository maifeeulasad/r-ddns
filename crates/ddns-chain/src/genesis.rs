// Genesis configuration — the only place admin identities enter the system.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// Admins declared here are the root of the authorization DAG:
//   - They are the only identities permitted to issue admin-only txs
//     (CreateRegistry / DeleteRegistry / BackfillRegistry).
//   - A subset of them (`authorities`) is also the PoA proposer/finalizer
//     set. By default every admin is an authority; both are configurable.
//
// Peers whose pubkey is not in this file can still sync and resolve, but
// cannot produce admin-only txs.

use ddns_crypto::{sha256, Address, Hash, PublicKey};
use serde::{Deserialize, Serialize};

use crate::codec::encode;
use crate::error::ChainError;
use crate::role::Role;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Genesis {
    pub chain_id: String,
    pub timestamp_ms: i64,
    /// Admins — may issue admin-only txs.
    pub admins: Vec<PublicKey>,
    /// Authorities — may propose and finalize blocks (PoA).
    pub authorities: Vec<PublicKey>,
}

impl Genesis {
    pub fn new(chain_id: impl Into<String>, timestamp_ms: i64) -> Self {
        Genesis {
            chain_id: chain_id.into(),
            timestamp_ms,
            admins: Vec::new(),
            authorities: Vec::new(),
        }
    }

    pub fn with_admin(mut self, pk: PublicKey) -> Self {
        self.admins.push(pk);
        self
    }

    pub fn with_authority(mut self, pk: PublicKey) -> Self {
        self.authorities.push(pk);
        self
    }

    pub fn is_admin(&self, pk: &PublicKey) -> bool {
        self.admins.iter().any(|a| a == pk)
    }

    pub fn is_authority(&self, pk: &PublicKey) -> bool {
        self.authorities.iter().any(|a| a == pk)
    }

    /// Classify a public key against the genesis admin set.
    /// RegistryOwner-ness is state-dependent and resolved elsewhere.
    pub fn role_of(&self, pk: &PublicKey) -> Role {
        if self.is_admin(pk) {
            Role::Admin
        } else {
            Role::Peer
        }
    }

    pub fn admin_addresses(&self) -> Vec<Address> {
        self.admins.iter().map(Address::from_public_key).collect()
    }

    /// Hash commitment to genesis — doubles as the chain's `prev_hash` for
    /// block 0 and as a chain-id anchor.
    pub fn hash(&self) -> Result<Hash, ChainError> {
        Ok(sha256(&encode(self)?))
    }
}
