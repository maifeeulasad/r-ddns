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
use crate::record::{DnsRecord, RecordKind};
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

    /// Registry owner: create a typed DNS record (A/AAAA/CNAME/TXT).
    /// A records are also expressible via RegisterDomain for backward
    /// compatibility; both paths write to the same physical storage.
    RegisterRecord {
        registry: RegistryId,
        name: String,
        record: DnsRecord,
        nonce: u64,
    },

    /// Registry owner: replace the value of an existing record
    /// identified by (name, kind-of-new-value).
    UpdateRecord {
        registry: RegistryId,
        name: String,
        record: DnsRecord,
        nonce: u64,
    },

    /// Registry owner: remove a record of a specific kind.
    UnregisterRecord {
        registry: RegistryId,
        name: String,
        kind: RecordKind,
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
            Transaction::RegisterRecord { .. }   => "RegisterRecord",
            Transaction::UpdateRecord { .. }     => "UpdateRecord",
            Transaction::UnregisterRecord { .. } => "UnregisterRecord",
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
            | Transaction::UnregisterDomain { .. }
            | Transaction::RegisterRecord { .. }
            | Transaction::UpdateRecord { .. }
            | Transaction::UnregisterRecord { .. } => Role::RegistryOwner,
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
            | Transaction::RemoveAdmin { nonce, .. }
            | Transaction::RegisterRecord { nonce, .. }
            | Transaction::UpdateRecord { nonce, .. }
            | Transaction::UnregisterRecord { nonce, .. } => *nonce,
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

// =============================================================================
// Schema envelope
//
// `Transaction` is a bincode-encoded Rust enum: variant ORDER is the wire
// format. Appending a new variant is safe, but inserting one in the middle
// — or splitting one — invalidates every signed byte in history.
//
// `TransactionEnvelope` protects against that. The envelope itself is the
// bincode-encoded enum we sign over. v1 pins today's `Transaction` enum;
// a future schema (new field layouts, replacement types, migration txs
// that never existed in v1) lands as `V2(...)` without touching v1's
// bincode tag. A node that decodes an envelope it doesn't know how to
// interpret can refuse cleanly instead of silently mis-parsing.
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionEnvelope {
    /// Schema v1: everything shipped with 0.1. New variants added to
    /// `Transaction` here still fall under V1 — only an incompatible
    /// shape change (e.g. renaming a field, re-typing a nonce) forces
    /// a V2.
    V1(Transaction),
}

impl TransactionEnvelope {
    pub fn as_inner(&self) -> &Transaction {
        match self {
            TransactionEnvelope::V1(t) => t,
        }
    }

    pub fn op_name(&self) -> &'static str {
        self.as_inner().op_name()
    }

    pub fn required_role(&self) -> Role {
        self.as_inner().required_role()
    }

    pub fn nonce(&self) -> u64 {
        self.as_inner().nonce()
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ChainError> {
        encode(self)
    }

    pub fn hash(&self) -> Result<Hash, ChainError> {
        Ok(sha256(&self.canonical_bytes()?))
    }
}

impl From<Transaction> for TransactionEnvelope {
    fn from(t: Transaction) -> Self {
        TransactionEnvelope::V1(t)
    }
}

/// A transaction bundled with its author's public key and signature.
///
/// The `tx` field is the versioned envelope so the signed bytes carry an
/// explicit schema tag. Existing call sites that pass a bare
/// `Transaction::X { .. }` keep working via the `From<Transaction>`
/// conversion in `SignedTx::sign`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTx {
    pub tx: TransactionEnvelope,
    pub signer: PublicKey,
    pub signature: Signature,
}

impl SignedTx {
    /// Sign anything convertible into a `TransactionEnvelope`
    /// (`Transaction` auto-wraps as V1).
    pub fn sign<T, S>(tx: T, signer: &S) -> Result<Self, ChainError>
    where
        T: Into<TransactionEnvelope>,
        S: Signer,
    {
        let envelope: TransactionEnvelope = tx.into();
        let msg = envelope.canonical_bytes()?;
        let signature = signer.sign(&msg);
        Ok(SignedTx {
            tx: envelope,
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

    /// Shortcut: the inner `Transaction` payload.
    pub fn inner(&self) -> &Transaction {
        self.tx.as_inner()
    }
}
