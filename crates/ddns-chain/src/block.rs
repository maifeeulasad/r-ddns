// Block + BlockHeader.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// A block is a header + an ordered batch of signed transactions. The
// header carries the parent hash, proposer public key, timestamp, and a
// commitment to state (`state_root`) and txs (`tx_root`). The proposer
// signs the header hash.

use ddns_crypto::{sha256, Hash, PublicKey, Signature, Signer};
use serde::{Deserialize, Serialize};

use crate::codec::encode;
use crate::error::ChainError;
use crate::tx::SignedTx;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub prev_hash: Hash,
    pub timestamp_ms: i64,
    pub proposer: PublicKey,
    pub tx_root: Hash,
    pub state_root: Hash,
}

impl BlockHeader {
    pub fn hash(&self) -> Result<Hash, ChainError> {
        Ok(sha256(&encode(self)?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub txs: Vec<SignedTx>,
    /// Proposer's signature over `header.hash()`.
    pub signature: Signature,
}

impl Block {
    /// Compute a tx-root commitment by hashing the sequential bincode of
    /// every tx. Simple but deterministic; a Merkle tree can replace it
    /// later without changing the public API.
    pub fn compute_tx_root(txs: &[SignedTx]) -> Result<Hash, ChainError> {
        let mut buf: Vec<u8> = Vec::new();
        for tx in txs {
            buf.extend_from_slice(tx.hash()?.as_bytes());
        }
        Ok(sha256(&buf))
    }

    /// Construct and sign a block.
    pub fn build<S: Signer>(
        height: u64,
        prev_hash: Hash,
        timestamp_ms: i64,
        state_root: Hash,
        txs: Vec<SignedTx>,
        proposer: &S,
    ) -> Result<Self, ChainError> {
        let tx_root = Self::compute_tx_root(&txs)?;
        let header = BlockHeader {
            height,
            prev_hash,
            timestamp_ms,
            proposer: proposer.public_key(),
            tx_root,
            state_root,
        };
        let header_hash = header.hash()?;
        let signature = proposer.sign(header_hash.as_bytes());
        Ok(Block {
            header,
            txs,
            signature,
        })
    }

    /// Verify the proposer's signature over the header hash.
    pub fn verify_signature(&self) -> Result<(), ChainError> {
        let header_hash = self.header.hash()?;
        self.header
            .proposer
            .verify(header_hash.as_bytes(), &self.signature)
            .map_err(ChainError::from)
    }

    /// Verify that `header.tx_root` matches `self.txs`.
    pub fn verify_tx_root(&self) -> Result<(), ChainError> {
        let computed = Self::compute_tx_root(&self.txs)?;
        if computed != self.header.tx_root {
            return Err(ChainError::InvalidBlock(
                "tx_root does not match txs".into(),
            ));
        }
        Ok(())
    }

    pub fn hash(&self) -> Result<Hash, ChainError> {
        self.header.hash()
    }
}
