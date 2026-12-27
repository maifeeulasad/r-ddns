// ddns-crypto: cryptographic primitives for r-ddns.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

pub mod hash;
pub mod address;
pub mod keys;
pub mod signer;
pub mod error;

pub use error::CryptoError;
pub use hash::{sha256, Hash, Hasher, Sha256Hasher};
pub use address::Address;
pub use keys::{KeyPair, PublicKey, Signature};
pub use signer::Signer;
