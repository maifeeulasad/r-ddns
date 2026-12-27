// Wire messages for the gossip overlay.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use ddns_chain::{Block, SignedTx};
use ddns_crypto::{sha256, Hash};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum NetworkMessage {
    /// A signed transaction to be gossiped into mempools.
    Tx(SignedTx),
    /// A block to be gossiped to peers.
    Block(Block),
    /// Simple keep-alive / peer-handshake tag.
    Hello { chain_id: String },
}

impl NetworkMessage {
    /// Content hash used for dedup in gossip caches.
    pub fn digest(&self) -> Hash {
        let bytes = bincode::serialize(self).unwrap_or_default();
        sha256(&bytes)
    }

    pub fn kind(&self) -> &'static str {
        match self {
            NetworkMessage::Tx(_) => "tx",
            NetworkMessage::Block(_) => "block",
            NetworkMessage::Hello { .. } => "hello",
        }
    }
}
