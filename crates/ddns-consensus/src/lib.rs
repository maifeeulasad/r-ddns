// ddns-consensus: Proof-of-Authority engine + Blockchain driver.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// OOP layering:
//   ConsensusEngine — trait describing any proposer-selection /
//                     block-validation scheme. Chain driver depends on
//                     the trait so alternative engines (BFT, Raft-like)
//                     can be plugged in later.
//   PoaEngine      — round-robin PoA over the authority set declared in
//                     Genesis.
//   Blockchain     — owns a `StateMut` + `Genesis` and applies blocks
//                     using the engine's rules.

pub mod engine;
pub mod poa;
pub mod blockchain;
pub mod error;

pub use engine::ConsensusEngine;
pub use poa::PoaEngine;
pub use blockchain::Blockchain;
pub use error::ConsensusError;
