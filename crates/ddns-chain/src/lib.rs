// ddns-chain: block, transaction, and role types.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// OOP layering:
//   Role          — enum of authorization levels.
//   Transaction   — enum of chain-visible operations, each declaring the
//                   role it requires via `required_role()`.
//   SignedTx      — a `Transaction` wrapped with its signer's public key
//                   and an ed25519 signature; `verify()` checks the signature.
//   Block         — an ordered batch of `SignedTx` carrying its own
//                   proposer signature and parent hash.
//   Genesis       — the initial authority set (admins + authorities).
//
// Admin-vs-peer control:
//   - Admins (declared in Genesis) are the only identities allowed to
//     issue registry-distribution/backfill/edit txs. This is checked in
//     `ddns-chain` by matching `Transaction::required_role()` against the
//     signer's role (resolved from genesis + on-chain state).
//   - Non-admin peers can still sync, verify, gossip, and resolve queries
//     — they just can't produce admin-only txs.

pub mod error;
pub mod role;
pub mod registry;
pub mod record;
pub mod tx;
pub mod block;
pub mod genesis;
pub mod codec;
pub mod state;
pub mod staged;
pub mod transition;

pub use error::ChainError;
pub use role::Role;
pub use record::{DnsRecord, RecordKind};
pub use registry::{RegistryId, RegistryRecord};
pub use tx::{DomainRecord, SignedTx, Transaction, TransactionEnvelope};
pub use block::{Block, BlockHeader};
pub use genesis::Genesis;
pub use staged::StagedState;
pub use state::{MemState, SledState, StateMut, StateView};
pub use transition::StateTransition;
