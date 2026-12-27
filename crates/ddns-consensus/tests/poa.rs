// PoA + Blockchain integration tests.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use ddns_chain::{Genesis, MemState, SignedTx, Transaction};
use ddns_consensus::{Blockchain, ConsensusEngine, PoaEngine};
use ddns_crypto::{Address, KeyPair};

fn make_chain(admin: &KeyPair) -> Blockchain<MemState, PoaEngine> {
    let g = Genesis::new("r-ddns-test", 0)
        .with_admin(admin.public())
        .with_authority(admin.public());
    Blockchain::new(g, MemState::new(), PoaEngine::new()).unwrap()
}

#[test]
fn round_robin_selects_proposer() {
    let a = KeyPair::generate();
    let b = KeyPair::generate();
    let g = Genesis::new("t", 0)
        .with_authority(a.public())
        .with_authority(b.public());
    let eng = PoaEngine::new();
    assert_eq!(eng.proposer_at(&g, 1).unwrap(), a.public());
    assert_eq!(eng.proposer_at(&g, 2).unwrap(), b.public());
    assert_eq!(eng.proposer_at(&g, 3).unwrap(), a.public());
}

#[test]
fn produce_and_apply_block_lifts_head() {
    let admin = KeyPair::generate();
    let owner = KeyPair::generate();
    let chain = make_chain(&admin);

    let tx = SignedTx::sign(
        Transaction::CreateRegistry {
            owner: Address::from_public_key(&owner.public()),
            nonce: 0,
        },
        &admin,
    )
    .unwrap();

    assert_eq!(chain.head_height(), 0);
    let _block = chain.produce_block(vec![tx], 1, &admin).unwrap();
    assert_eq!(chain.head_height(), 1);
}

#[test]
fn failed_tx_in_block_leaves_state_untouched() {
    use ddns_chain::{registry::RegistryId, StateView};
    let admin = KeyPair::generate();
    let owner = KeyPair::generate();
    let chain = make_chain(&admin);
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);

    // First block: create the registry so we have a stable baseline.
    let seed = SignedTx::sign(
        Transaction::CreateRegistry { owner: owner_addr, nonce: 0 },
        &admin,
    )
    .unwrap();
    chain.produce_block(vec![seed], 1, &admin).unwrap();
    let head_before = chain.head_height();
    let hash_before = chain.head_hash();

    // Build a block whose first tx is valid but second tx is bogus
    // (non-admin trying to delete the registry). The block must be
    // rejected AND the valid first tx must not have landed.
    let valid = SignedTx::sign(
        Transaction::RegisterDomain {
            registry: id,
            domain: "a.example".into(),
            ip: "1.1.1.1".into(),
            nonce: 0,
        },
        &owner,
    )
    .unwrap();
    let stranger = KeyPair::generate();
    let bogus = SignedTx::sign(
        Transaction::DeleteRegistry { registry: id, nonce: 0 },
        &stranger,
    )
    .unwrap();

    let err = chain
        .produce_block(vec![valid, bogus], 2, &admin)
        .expect_err("block should be rejected");
    let _ = err;

    // Chain head is unchanged.
    assert_eq!(chain.head_height(), head_before);
    assert_eq!(chain.head_hash(), hash_before);

    // And the valid tx DID NOT leak to state.
    assert!(
        chain
            .state
            .get_domain(&id, "a.example")
            .unwrap()
            .is_none(),
        "partially-applied tx leaked to base state",
    );
}

#[test]
fn block_from_non_authority_rejected() {
    let admin = KeyPair::generate();
    let imposter = KeyPair::generate();
    let chain = make_chain(&admin);

    // Imposter tries to propose a block (bypassing "produce_block" expected
    // use by constructing one via the chain-produce API with imposter as
    // the signer). Because `produce_block` checks against the engine,
    // this should fail.
    let tx = SignedTx::sign(
        Transaction::CreateRegistry {
            owner: Address::from_public_key(&imposter.public()),
            nonce: 0,
        },
        &admin,
    )
    .unwrap();
    assert!(chain.produce_block(vec![tx], 1, &imposter).is_err());
}

#[test]
fn block_with_backwards_timestamp_is_rejected() {
    let admin = KeyPair::generate();
    let owner = KeyPair::generate();
    let chain = make_chain(&admin);

    // First block at ts=100.
    let t1 = SignedTx::sign(
        Transaction::CreateRegistry {
            owner: Address::from_public_key(&owner.public()),
            nonce: 0,
        },
        &admin,
    )
    .unwrap();
    chain.produce_block(vec![t1], 100, &admin).unwrap();

    // Second block at ts=50 (earlier) must be rejected before any state
    // write lands.
    let t2 = SignedTx::sign(
        Transaction::CreateRegistry {
            owner: Address::from_public_key(&KeyPair::generate().public()),
            nonce: 1,
        },
        &admin,
    )
    .unwrap();
    assert!(chain.produce_block(vec![t2], 50, &admin).is_err());
    assert_eq!(chain.head_height(), 1);
    assert_eq!(chain.head_timestamp_ms(), 100);
}

#[test]
fn registered_domain_is_resolvable_after_block() {
    use ddns_chain::{registry::RegistryId, StateView};
    let admin = KeyPair::generate();
    let owner = KeyPair::generate();
    let chain = make_chain(&admin);
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);

    let t1 = SignedTx::sign(
        Transaction::CreateRegistry { owner: owner_addr, nonce: 0 },
        &admin,
    )
    .unwrap();
    chain.produce_block(vec![t1], 1, &admin).unwrap();

    let t2 = SignedTx::sign(
        Transaction::RegisterDomain {
            registry: id,
            domain: "r-ddns.example".into(),
            ip: "10.0.0.1".into(),
            nonce: 0,
        },
        &owner,
    )
    .unwrap();
    chain.produce_block(vec![t2], 2, &admin).unwrap();

    assert_eq!(
        chain
            .state
            .get_domain(&id, "r-ddns.example")
            .unwrap()
            .as_deref(),
        Some("10.0.0.1")
    );
}
