// Chain type tests.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use ddns_chain::{Block, Genesis, Role, SignedTx, Transaction, TransactionEnvelope};
use ddns_chain::registry::RegistryId;
use ddns_crypto::{Address, KeyPair};

#[test]
fn transaction_declares_role() {
    let registry = RegistryId::new(Address::from_public_key(&KeyPair::generate().public()));
    let t1 = Transaction::CreateRegistry { owner: *registry.as_address(), nonce: 0 };
    assert_eq!(t1.required_role(), Role::Admin);

    let t2 = Transaction::RegisterDomain {
        registry,
        domain: "example.com".into(),
        ip: "1.2.3.4".into(),
        nonce: 1,
    };
    assert_eq!(t2.required_role(), Role::RegistryOwner);
}

#[test]
fn signed_tx_verifies() {
    let kp = KeyPair::generate();
    let tx = Transaction::CreateRegistry {
        owner: Address::from_public_key(&kp.public()),
        nonce: 0,
    };
    let signed = SignedTx::sign(tx, &kp).expect("sign");
    signed.verify_signature().expect("verify");
}

#[test]
fn tampered_tx_fails_verify() {
    let kp = KeyPair::generate();
    let tx = Transaction::CreateRegistry {
        owner: Address::from_public_key(&kp.public()),
        nonce: 0,
    };
    let mut signed = SignedTx::sign(tx, &kp).unwrap();
    // Tamper with payload after signing.
    signed.tx = TransactionEnvelope::V1(Transaction::CreateRegistry {
        owner: Address::from_public_key(&kp.public()),
        nonce: 999,
    });
    assert!(signed.verify_signature().is_err());
}

#[test]
fn block_builds_and_verifies() {
    let admin = KeyPair::generate();
    let tx = Transaction::CreateRegistry {
        owner: Address::from_public_key(&admin.public()),
        nonce: 0,
    };
    let signed = SignedTx::sign(tx, &admin).unwrap();

    let genesis = Genesis::new("r-ddns-test", 0).with_admin(admin.public());
    let prev = genesis.hash().unwrap();

    let state_root = ddns_crypto::Hash::ZERO;
    let block = Block::build(1, prev, 1, state_root, vec![signed], &admin).unwrap();

    block.verify_signature().expect("block sig");
    block.verify_tx_root().expect("tx root");
}

#[test]
fn signed_bytes_carry_schema_version() {
    // A signed tx's canonical bytes include the envelope tag, so two
    // txs with identical inner payloads but different version tags
    // produce different signatures / hashes. This is the invariant
    // that lets a future V2 land without colliding with historic V1.
    let kp = KeyPair::generate();
    let inner = Transaction::CreateRegistry {
        owner: Address::from_public_key(&kp.public()),
        nonce: 0,
    };
    let signed = SignedTx::sign(inner.clone(), &kp).unwrap();
    let raw_inner_bytes = inner.canonical_bytes().unwrap();
    let envelope_bytes = signed.tx.canonical_bytes().unwrap();
    assert_ne!(
        raw_inner_bytes, envelope_bytes,
        "envelope must prepend a schema tag that distinguishes it from a bare Transaction",
    );
}

#[test]
fn role_ordering() {
    assert!(Role::Admin > Role::RegistryOwner);
    assert!(Role::RegistryOwner > Role::Peer);
    assert!(Role::Admin.satisfies(Role::RegistryOwner));
    assert!(!Role::Peer.satisfies(Role::RegistryOwner));
}
