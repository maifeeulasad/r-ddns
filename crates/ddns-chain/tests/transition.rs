// End-to-end tests for the state-transition rules.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use ddns_chain::{
    registry::RegistryId, DomainRecord, Genesis, MemState, SignedTx, StateTransition,
    StateView, Transaction,
};
use ddns_crypto::{Address, KeyPair};

fn setup() -> (Genesis, KeyPair, KeyPair, MemState) {
    let admin = KeyPair::generate();
    let owner = KeyPair::generate();
    let g = Genesis::new("r-ddns-test", 0).with_admin(admin.public());
    (g, admin, owner, MemState::new())
}

#[test]
fn only_admin_can_create_registry() {
    let (g, admin, owner, st) = setup();
    let owner_addr = Address::from_public_key(&owner.public());

    // Non-admin attempt → rejected.
    let bad = SignedTx::sign(
        Transaction::CreateRegistry { owner: owner_addr, nonce: 0 },
        &owner,
    )
    .unwrap();
    let tr = StateTransition::new(&st, &g, 1);
    assert!(tr.apply(&bad).is_err());

    // Admin → accepted.
    let good = SignedTx::sign(
        Transaction::CreateRegistry { owner: owner_addr, nonce: 0 },
        &admin,
    )
    .unwrap();
    tr.apply(&good).expect("admin create");
    let id = RegistryId::new(owner_addr);
    assert!(st.get_registry(&id).unwrap().is_some());
}

#[test]
fn only_registry_owner_can_register_domain() {
    let (g, admin, owner, st) = setup();
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);

    // Admin seeds the registry.
    let create = SignedTx::sign(
        Transaction::CreateRegistry { owner: owner_addr, nonce: 0 },
        &admin,
    )
    .unwrap();
    let tr = StateTransition::new(&st, &g, 1);
    tr.apply(&create).unwrap();

    // Stranger → rejected.
    let stranger = KeyPair::generate();
    let bad = SignedTx::sign(
        Transaction::RegisterDomain {
            registry: id,
            domain: "example.com".into(),
            ip: "1.2.3.4".into(),
            nonce: 0,
        },
        &stranger,
    )
    .unwrap();
    assert!(tr.apply(&bad).is_err());

    // Owner → accepted.
    let good = SignedTx::sign(
        Transaction::RegisterDomain {
            registry: id,
            domain: "example.com".into(),
            ip: "1.2.3.4".into(),
            nonce: 0,
        },
        &owner,
    )
    .unwrap();
    tr.apply(&good).unwrap();
    assert_eq!(
        st.get_domain(&id, "example.com").unwrap().as_deref(),
        Some("1.2.3.4")
    );
}

#[test]
fn admin_may_act_on_any_registry() {
    let (g, admin, owner, st) = setup();
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);

    let tr = StateTransition::new(&st, &g, 1);
    tr.apply(
        &SignedTx::sign(
            Transaction::CreateRegistry { owner: owner_addr, nonce: 0 },
            &admin,
        )
        .unwrap(),
    )
    .unwrap();

    // Admin can register a domain directly in the owner's registry.
    let admin_reg = SignedTx::sign(
        Transaction::RegisterDomain {
            registry: id,
            domain: "a.example".into(),
            ip: "9.9.9.9".into(),
            nonce: 0,
        },
        &admin,
    )
    .unwrap();
    tr.apply(&admin_reg).unwrap();

    // Admin backfill.
    let backfill = SignedTx::sign(
        Transaction::BackfillRegistry {
            registry: id,
            entries: vec![
                DomainRecord { domain: "b.example".into(), ip: "8.8.8.8".into() },
                DomainRecord { domain: "c.example".into(), ip: "7.7.7.7".into() },
            ],
            nonce: 1,
        },
        &admin,
    )
    .unwrap();
    tr.apply(&backfill).unwrap();

    let all = st.list_domains(&id).unwrap();
    assert_eq!(all.len(), 3);
}

#[test]
fn delete_registry_cascades_domains() {
    let (g, admin, owner, st) = setup();
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);
    let tr = StateTransition::new(&st, &g, 1);

    tr.apply(
        &SignedTx::sign(
            Transaction::CreateRegistry { owner: owner_addr, nonce: 0 },
            &admin,
        )
        .unwrap(),
    )
    .unwrap();
    tr.apply(
        &SignedTx::sign(
            Transaction::RegisterDomain {
                registry: id,
                domain: "x.example".into(),
                ip: "1.1.1.1".into(),
                nonce: 0,
            },
            &owner,
        )
        .unwrap(),
    )
    .unwrap();

    tr.apply(
        &SignedTx::sign(
            Transaction::DeleteRegistry { registry: id, nonce: 1 },
            &admin,
        )
        .unwrap(),
    )
    .unwrap();

    assert!(st.get_registry(&id).unwrap().is_none());
    assert!(st.get_domain(&id, "x.example").unwrap().is_none());
}

#[test]
fn malformed_ip_is_rejected() {
    let (g, admin, owner, st) = setup();
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);
    let tr = StateTransition::new(&st, &g, 1);

    tr.apply(
        &SignedTx::sign(
            Transaction::CreateRegistry { owner: owner_addr, nonce: 0 },
            &admin,
        )
        .unwrap(),
    )
    .unwrap();

    // RegisterDomain with a non-IP value → rejected.
    let bad = SignedTx::sign(
        Transaction::RegisterDomain {
            registry: id,
            domain: "example.com".into(),
            ip: "not-an-ip".into(),
            nonce: 0,
        },
        &owner,
    )
    .unwrap();
    assert!(tr.apply(&bad).is_err());
    assert!(st.get_domain(&id, "example.com").unwrap().is_none());

    // Valid IP accepted, then UpdateDomain with garbage rejected.
    tr.apply(
        &SignedTx::sign(
            Transaction::RegisterDomain {
                registry: id,
                domain: "example.com".into(),
                ip: "1.2.3.4".into(),
                nonce: 0,
            },
            &owner,
        )
        .unwrap(),
    )
    .unwrap();
    let bad_upd = SignedTx::sign(
        Transaction::UpdateDomain {
            registry: id,
            domain: "example.com".into(),
            new_ip: "also-not-an-ip".into(),
            nonce: 1,
        },
        &owner,
    )
    .unwrap();
    assert!(tr.apply(&bad_upd).is_err());
    assert_eq!(
        st.get_domain(&id, "example.com").unwrap().as_deref(),
        Some("1.2.3.4"),
    );

    // IPv6 is accepted.
    let v6 = SignedTx::sign(
        Transaction::UpdateDomain {
            registry: id,
            domain: "example.com".into(),
            new_ip: "2001:db8::1".into(),
            nonce: 2,
        },
        &owner,
    )
    .unwrap();
    tr.apply(&v6).unwrap();
    assert_eq!(
        st.get_domain(&id, "example.com").unwrap().as_deref(),
        Some("2001:db8::1"),
    );
}

#[test]
fn state_root_changes_on_writes() {
    let (g, admin, owner, st) = setup();
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);
    let tr = StateTransition::new(&st, &g, 1);

    let r0 = st.state_root().unwrap();
    tr.apply(
        &SignedTx::sign(
            Transaction::CreateRegistry { owner: owner_addr, nonce: 0 },
            &admin,
        )
        .unwrap(),
    )
    .unwrap();
    let r1 = st.state_root().unwrap();
    assert_ne!(r0, r1);

    tr.apply(
        &SignedTx::sign(
            Transaction::RegisterDomain {
                registry: id,
                domain: "y.example".into(),
                ip: "2.2.2.2".into(),
                nonce: 0,
            },
            &owner,
        )
        .unwrap(),
    )
    .unwrap();
    let r2 = st.state_root().unwrap();
    assert_ne!(r1, r2);
}
