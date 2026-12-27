// Transaction types.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// Each `Transaction` variant declares the minimum role required to issue
// it. `SignedTx` wraps a `Transaction` with its signer's public key and a
// signature; the chain never accepts an unsigned `Transaction`.

use ddns_crypto::{sha256, Address, Hash, PublicKey, Signature, Signer};
use serde::{Deserialize, Serialize};

use crate::codec::encode;
use crate::error::ChainError;
use crate::registry::RegistryId;
use crate::role::Role;

/// A single `(domain, ip)` pair carried by `BackfillRegistry`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRecord {
    pub domain: String,
    pub ip: String,
}

/// Chain-visible operations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Transaction {
    /// Admin-only: deploy a new registry under `owner`.
    CreateRegistry {
        owner: Address,
        nonce: u64,
    },

    /// Admin-only: destroy an existing registry.
    DeleteRegistry {
        registry: RegistryId,
        nonce: u64,
    },

    /// Admin-only: bulk-insert/overwrite records in a registry.
    /// Used for migration, recovery, and seeding from the admin side.
    BackfillRegistry {
        registry: RegistryId,
        entries: Vec<DomainRecord>,
        nonce: u64,
    },

    /// Registry owner: register a new domain.
    RegisterDomain {
        registry: RegistryId,
        domain: String,
        ip: String,
        nonce: u64,
    },

    /// Registry owner: update the IP of an existing domain.
    UpdateDomain {
        registry: RegistryId,
        domain: String,
        new_ip: String,
        nonce: u64,
    },

    /// Registry owner: remove a domain.
    UnregisterDomain {
        registry: RegistryId,
        domain: String,
        nonce: u64,
    },

    /// Admin-only: add `new_admin` to the chain's admin set.
    /// Idempotent — adding an already-present admin succeeds as a no-op.
    AddAdmin {
        new_admin: PublicKey,
        nonce: u64,
    },

    /// Admin-only: remove an admin from the chain's admin set.
    /// Refuses if removal would leave zero admins.
    RemoveAdmin {
        admin: PublicKey,
        nonce: u64,
    },
}

impl Transaction {
    /// Short human-readable op name (used in errors/logs).
    pub fn op_name(&self) -> &'static str {
        match self {
            Transaction::CreateRegistry { .. }   => "CreateRegistry",
            Transaction::DeleteRegistry { .. }   => "DeleteRegistry",
            Transaction::BackfillRegistry { .. } => "BackfillRegistry",
            Transaction::RegisterDomain { .. }   => "RegisterDomain",
            Transaction::UpdateDomain { .. }     => "UpdateDomain",
            Transaction::UnregisterDomain { .. } => "UnregisterDomain",
            Transaction::AddAdmin { .. }         => "AddAdmin",
            Transaction::RemoveAdmin { .. }      => "RemoveAdmin",
        }
    }

    /// Minimum role required to issue this transaction.
    ///
    /// Note: being a `RegistryOwner` *for the specific registry* is checked
    /// at state-transition time; this method only expresses the role tier.
    pub fn required_role(&self) -> Role {
        match self {
            Transaction::CreateRegistry { .. }
            | Transaction::DeleteRegistry { .. }
            | Transaction::BackfillRegistry { .. }
            | Transaction::AddAdmin { .. }
            | Transaction::RemoveAdmin { .. } => Role::Admin,

            Transaction::RegisterDomain { .. }
            | Transaction::UpdateDomain { .. }
            | Transaction::UnregisterDomain { .. } => Role::RegistryOwner,
        }
    }

    /// The per-signer nonce carried by this transaction.
    pub fn nonce(&self) -> u64 {
        match self {
            Transaction::CreateRegistry { nonce, .. }
            | Transaction::DeleteRegistry { nonce, .. }
            | Transaction::BackfillRegistry { nonce, .. }
            | Transaction::RegisterDomain { nonce, .. }
            | Transaction::UpdateDomain { nonce, .. }
            | Transaction::UnregisterDomain { nonce, .. }
            | Transaction::AddAdmin { nonce, .. }
            | Transaction::RemoveAdmin { nonce, .. } => *nonce,
        }
    }

    /// Canonical byte serialization used for hashing and signing.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ChainError> {
        encode(self)
    }

    /// 32-byte content hash of this transaction.
    pub fn hash(&self) -> Result<Hash, ChainError> {
        Ok(sha256(&self.canonical_bytes()?))
    }
}

/// A transaction bundled with its author's public key and signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTx {
    pub tx: Transaction,
    pub signer: PublicKey,
    pub signature: Signature,
}

impl SignedTx {
    /// Sign a `Transaction` with the given `Signer`.
    pub fn sign<S: Signer>(tx: Transaction, signer: &S) -> Result<Self, ChainError> {
        let msg = tx.canonical_bytes()?;
        let signature = signer.sign(&msg);
        Ok(SignedTx {
            tx,
            signer: signer.public_key(),
            signature,
        })
    }

    /// Verify that the signature matches `tx` and `signer`.
    pub fn verify_signature(&self) -> Result<(), ChainError> {
        let msg = self.tx.canonical_bytes()?;
        self.signer
            .verify(&msg, &self.signature)
            .map_err(ChainError::from)
    }

    /// 32-byte hash of the signed transaction (tx + signer + signature).
    pub fn hash(&self) -> Result<Hash, ChainError> {
        Ok(sha256(&encode(self)?))
    }

    /// Address derived from the signer's public key.
    pub fn signer_address(&self) -> Address {
        Address::from_public_key(&self.signer)
    }
}
