// Resolver smoke test over a real chain (SledState in a tempdir).
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use std::sync::Arc;

use ddns_chain::{registry::RegistryId, Genesis, SignedTx, SledState, Transaction};
use ddns_consensus::{Blockchain, PoaEngine};
use ddns_crypto::{Address, KeyPair};
use ddns_resolver::{ChainResolver, DomainResolver};

#[test]
fn chain_resolver_finds_registered_domain() {
    let tmp = tempfile::tempdir().unwrap();
    let state = SledState::open(tmp.path().join("state")).unwrap();

    let admin = KeyPair::generate();
    let owner = KeyPair::generate();
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);

    let g = Genesis::new("r-ddns-test", 0)
        .with_admin(admin.public())
        .with_authority(admin.public());

    let chain = Arc::new(Blockchain::new(g, state, PoaEngine::new()).unwrap());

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
            ip: "10.0.0.7".into(),
            nonce: 0,
        },
        &owner,
    )
    .unwrap();
    chain.produce_block(vec![t2], 2, &admin).unwrap();

    let resolver = ChainResolver::new(chain);
    assert_eq!(
        resolver.resolve("r-ddns.example"),
        Some("10.0.0.7".to_string())
    );
    assert_eq!(resolver.resolve_all("r-ddns.example"), vec!["10.0.0.7"]);
    assert_eq!(resolver.resolve("nope.example"), None);
}
