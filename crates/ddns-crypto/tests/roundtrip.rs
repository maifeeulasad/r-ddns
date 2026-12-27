// Integration test: sign/verify round-trip and address derivation.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use ddns_crypto::{Address, KeyPair, Signer};

#[test]
fn sign_verify_roundtrip() {
    let kp = KeyPair::generate();
    let msg = b"r-ddns authority says hi";
    let sig = kp.sign(msg);
    kp.public().verify(msg, &sig).expect("verify");

    let other = KeyPair::generate();
    assert!(other.public().verify(msg, &sig).is_err());
}

#[test]
fn address_is_deterministic() {
    let seed = [7u8; 32];
    let kp1 = KeyPair::from_seed(&seed);
    let kp2 = KeyPair::from_seed(&seed);
    assert_eq!(kp1.public(), kp2.public());
    assert_eq!(
        Address::from_public_key(&kp1.public()),
        Address::from_public_key(&kp2.public()),
    );
}

#[test]
fn address_hex_roundtrip() {
    let kp = KeyPair::generate();
    let addr = Address::from_public_key(&kp.public());
    let h = addr.to_hex();
    let parsed = Address::from_hex(&h).unwrap();
    assert_eq!(addr, parsed);
}
