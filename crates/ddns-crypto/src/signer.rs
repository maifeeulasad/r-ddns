// `Signer` interface — the OOP seam between "something that can sign" and
// the chain / consensus code that needs to produce signatures.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use crate::keys::{KeyPair, PublicKey, Signature};

/// Anything that can sign bytes and expose its public key.
///
/// By depending on this trait rather than `KeyPair`, callers can later plug
/// in HSM-backed signers, remote signers, or test doubles without touching
/// chain/consensus code.
pub trait Signer {
    fn public_key(&self) -> PublicKey;
    fn sign(&self, message: &[u8]) -> Signature;
}

impl Signer for KeyPair {
    fn public_key(&self) -> PublicKey {
        self.public()
    }
    fn sign(&self, message: &[u8]) -> Signature {
        KeyPair::sign(self, message)
    }
}
