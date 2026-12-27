// End-to-end tests for the state-transition rules.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use ddns_chain::{
    registry::RegistryId, DnsRecord, DomainRecord, Genesis, MemState, RecordKind, SignedTx,
    StateMut, StateTransition, StateView, Transaction,
};
use ddns_crypto::{Address, KeyPair};

fn setup() -> (Genesis, KeyPair, KeyPair, MemState) {
    let admin = KeyPair::generate();
    let owner = KeyPair::generate();
    let g = Genesis::new("r-ddns-test", 0).with_admin(admin.public());
    let st = MemState::new();
    // Mirror the seeding Blockchain::new does in production: genesis
    // admins land in state so admin auth is state-backed.
    st.put_admin(&admin.public()).unwrap();
    (g, admin, owner, st)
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
    // Admin's nonce was bumped by CreateRegistry (now expects 1).
    let admin_reg = SignedTx::sign(
        Transaction::RegisterDomain {
            registry: id,
            domain: "a.example".into(),
            ip: "9.9.9.9".into(),
            nonce: 1,
        },
        &admin,
    )
    .unwrap();
    tr.apply(&admin_reg).unwrap();

    // Admin backfill — admin's nonce now expects 2.
    let backfill = SignedTx::sign(
        Transaction::BackfillRegistry {
            registry: id,
            entries: vec![
                DomainRecord { domain: "b.example".into(), ip: "8.8.8.8".into() },
                DomainRecord { domain: "c.example".into(), ip: "7.7.7.7".into() },
            ],
            nonce: 2,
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
    // A failed tx does NOT burn the nonce slot — retry uses the same
    // nonce. Owner's nonce after the one accepted Register above is 1.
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

    // IPv6 is accepted — same nonce (1), the failed one never advanced.
    let v6 = SignedTx::sign(
        Transaction::UpdateDomain {
            registry: id,
            domain: "example.com".into(),
            new_ip: "2001:db8::1".into(),
            nonce: 1,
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
fn update_domain_cannot_be_replayed() {
    // Classic revert-to-old-value attack: owner issues two UpdateDomain
    // txs; attacker captures the first signed one off the wire and
    // replays it *after* the second has already landed. Without a
    // per-signer nonce the chain would happily accept the old signed
    // bytes and revert the current value.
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
                domain: "example.com".into(),
                ip: "1.1.1.1".into(),
                nonce: 0,
            },
            &owner,
        )
        .unwrap(),
    )
    .unwrap();

    // Owner updates to 2.2.2.2 (nonce 1 — their second tx).
    let first_update = SignedTx::sign(
        Transaction::UpdateDomain {
            registry: id,
            domain: "example.com".into(),
            new_ip: "2.2.2.2".into(),
            nonce: 1,
        },
        &owner,
    )
    .unwrap();
    tr.apply(&first_update).unwrap();
    assert_eq!(
        st.get_domain(&id, "example.com").unwrap().as_deref(),
        Some("2.2.2.2"),
    );

    // Owner updates to 3.3.3.3 (nonce 2).
    tr.apply(
        &SignedTx::sign(
            Transaction::UpdateDomain {
                registry: id,
                domain: "example.com".into(),
                new_ip: "3.3.3.3".into(),
                nonce: 2,
            },
            &owner,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        st.get_domain(&id, "example.com").unwrap().as_deref(),
        Some("3.3.3.3"),
    );

    // Attacker replays first_update. Chain must reject, value unchanged.
    let err = tr.apply(&first_update).expect_err("replay must be rejected");
    assert!(
        matches!(err, ddns_chain::ChainError::BadNonce { .. }),
        "expected BadNonce, got {err:?}",
    );
    assert_eq!(
        st.get_domain(&id, "example.com").unwrap().as_deref(),
        Some("3.3.3.3"),
    );
}

#[test]
fn failed_tx_does_not_burn_nonce_slot() {
    let (g, admin, _owner, st) = setup();
    let stranger = KeyPair::generate();
    let tr = StateTransition::new(&st, &g, 1);

    // Stranger's first attempt — unauthorized role — fails without
    // bumping their nonce.
    let bad = SignedTx::sign(
        Transaction::CreateRegistry {
            owner: Address::from_public_key(&stranger.public()),
            nonce: 0,
        },
        &stranger,
    )
    .unwrap();
    assert!(tr.apply(&bad).is_err());

    // Now admin issues a valid tx for the same owner address, then the
    // stranger submits a fresh RegisterDomain — still nonce 0, because
    // the earlier failure did not consume it.
    let owner_addr = Address::from_public_key(&stranger.public());
    let id = RegistryId::new(owner_addr);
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
                domain: "fresh.example".into(),
                ip: "1.2.3.4".into(),
                nonce: 0, // stranger's genuine first-ever tx
            },
            &stranger,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        st.get_domain(&id, "fresh.example").unwrap().as_deref(),
        Some("1.2.3.4"),
    );
}

#[test]
fn admin_rotation_add_and_remove() {
    let (g, admin, _owner, st) = setup();
    let tr = StateTransition::new(&st, &g, 1);

    // Admin A adds admin B.
    let new_admin = KeyPair::generate();
    tr.apply(
        &SignedTx::sign(
            Transaction::AddAdmin { new_admin: new_admin.public(), nonce: 0 },
            &admin,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(st
        .is_admin(&Address::from_public_key(&new_admin.public()))
        .unwrap());

    // B can now act as admin — create a registry.
    let owner2 = KeyPair::generate();
    let owner2_addr = Address::from_public_key(&owner2.public());
    tr.apply(
        &SignedTx::sign(
            Transaction::CreateRegistry { owner: owner2_addr, nonce: 0 },
            &new_admin,
        )
        .unwrap(),
    )
    .unwrap();

    // Admin A removes themselves. OK because B remains.
    tr.apply(
        &SignedTx::sign(
            Transaction::RemoveAdmin { admin: admin.public(), nonce: 1 },
            &admin,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!st.is_admin(&Address::from_public_key(&admin.public())).unwrap());

    // A can no longer act as admin.
    let imposter_try = SignedTx::sign(
        Transaction::CreateRegistry {
            owner: Address::from_public_key(&KeyPair::generate().public()),
            nonce: 2,
        },
        &admin,
    )
    .unwrap();
    assert!(tr.apply(&imposter_try).is_err());
}

#[test]
fn cannot_remove_the_last_admin() {
    let (g, admin, _owner, st) = setup();
    let tr = StateTransition::new(&st, &g, 1);

    let suicide = SignedTx::sign(
        Transaction::RemoveAdmin { admin: admin.public(), nonce: 0 },
        &admin,
    )
    .unwrap();
    let err = tr.apply(&suicide).expect_err("removing last admin must fail");
    let _ = err;
    // Admin still present.
    assert!(st.is_admin(&Address::from_public_key(&admin.public())).unwrap());
}

#[test]
fn reverse_index_finds_domain_across_registries() {
    use ddns_chain::registry::RegistryId;
    let (g, admin, _owner, st) = setup();
    let tr = StateTransition::new(&st, &g, 1);

    // Two registries both register the same name to different IPs.
    let o1 = KeyPair::generate();
    let o2 = KeyPair::generate();
    let a1 = Address::from_public_key(&o1.public());
    let a2 = Address::from_public_key(&o2.public());
    let r1 = RegistryId::new(a1);
    let r2 = RegistryId::new(a2);

    tr.apply(
        &SignedTx::sign(
            Transaction::CreateRegistry { owner: a1, nonce: 0 },
            &admin,
        )
        .unwrap(),
    )
    .unwrap();
    tr.apply(
        &SignedTx::sign(
            Transaction::CreateRegistry { owner: a2, nonce: 1 },
            &admin,
        )
        .unwrap(),
    )
    .unwrap();

    tr.apply(
        &SignedTx::sign(
            Transaction::RegisterDomain {
                registry: r1,
                domain: "shared.example".into(),
                ip: "10.0.0.1".into(),
                nonce: 0,
            },
            &o1,
        )
        .unwrap(),
    )
    .unwrap();
    tr.apply(
        &SignedTx::sign(
            Transaction::RegisterDomain {
                registry: r2,
                domain: "shared.example".into(),
                ip: "10.0.0.2".into(),
                nonce: 0,
            },
            &o2,
        )
        .unwrap(),
    )
    .unwrap();

    // The index returns both, in deterministic byte-sorted order.
    let hits = st.resolve_domain_everywhere("shared.example").unwrap();
    assert_eq!(hits.len(), 2);
    let ips: Vec<String> = hits.iter().map(|(_, ip)| ip.clone()).collect();
    assert!(ips.contains(&"10.0.0.1".to_string()));
    assert!(ips.contains(&"10.0.0.2".to_string()));

    // Unregister from r1 — the index entry is withdrawn, only r2 left.
    tr.apply(
        &SignedTx::sign(
            Transaction::UnregisterDomain {
                registry: r1,
                domain: "shared.example".into(),
                nonce: 1,
            },
            &o1,
        )
        .unwrap(),
    )
    .unwrap();
    let hits = st.resolve_domain_everywhere("shared.example").unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].1, "10.0.0.2");

    // Delete r2 — the index entry cascades out.
    tr.apply(
        &SignedTx::sign(
            Transaction::DeleteRegistry { registry: r2, nonce: 2 },
            &admin,
        )
        .unwrap(),
    )
    .unwrap();
    let hits = st.resolve_domain_everywhere("shared.example").unwrap();
    assert!(hits.is_empty());
}

#[test]
fn register_record_round_trip_all_four_kinds() {
    let (g, admin, owner, st) = setup();
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);
    let tr = StateTransition::new(&st, &g, 1);

    // Admin creates the registry.
    tr.apply(
        &SignedTx::sign(
            Transaction::CreateRegistry { owner: owner_addr, nonce: 0 },
            &admin,
        )
        .unwrap(),
    )
    .unwrap();

    // Owner registers one of each record kind.
    let records = [
        DnsRecord::A("1.2.3.4".into()),
        DnsRecord::Aaaa("2001:db8::1".into()),
        DnsRecord::Cname("target.example".into()),
        DnsRecord::Txt("v=r-ddns1 hi".into()),
    ];
    for (nonce, rec) in records.iter().enumerate() {
        tr.apply(
            &SignedTx::sign(
                Transaction::RegisterRecord {
                    registry: id,
                    name: "multi.example".into(),
                    record: rec.clone(),
                    nonce: nonce as u64,
                },
                &owner,
            )
            .unwrap(),
        )
        .unwrap();
    }

    // Round-trip: each kind readable, cross-registry index sees them.
    assert_eq!(
        st.get_record(&id, "multi.example", RecordKind::A).unwrap(),
        Some(DnsRecord::A("1.2.3.4".into()))
    );
    assert_eq!(
        st.get_record(&id, "multi.example", RecordKind::Aaaa)
            .unwrap(),
        Some(DnsRecord::Aaaa("2001:db8::1".into()))
    );
    assert_eq!(
        st.get_record(&id, "multi.example", RecordKind::Cname)
            .unwrap(),
        Some(DnsRecord::Cname("target.example".into()))
    );
    assert_eq!(
        st.get_record(&id, "multi.example", RecordKind::Txt)
            .unwrap(),
        Some(DnsRecord::Txt("v=r-ddns1 hi".into()))
    );

    // Reverse index returns correct typed records.
    let aaaa = st
        .resolve_records_everywhere("multi.example", RecordKind::Aaaa)
        .unwrap();
    assert_eq!(aaaa.len(), 1);
    assert_eq!(aaaa[0].1, DnsRecord::Aaaa("2001:db8::1".into()));

    // Garbage payloads are rejected.
    let bad = SignedTx::sign(
        Transaction::RegisterRecord {
            registry: id,
            name: "bad.example".into(),
            record: DnsRecord::Aaaa("not-a-v6".into()),
            nonce: 4,
        },
        &owner,
    )
    .unwrap();
    assert!(tr.apply(&bad).is_err());

    // Update replaces in-kind; A unchanged.
    tr.apply(
        &SignedTx::sign(
            Transaction::UpdateRecord {
                registry: id,
                name: "multi.example".into(),
                record: DnsRecord::Txt("v=r-ddns2 updated".into()),
                nonce: 4,
            },
            &owner,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        st.get_record(&id, "multi.example", RecordKind::Txt)
            .unwrap(),
        Some(DnsRecord::Txt("v=r-ddns2 updated".into()))
    );
    assert_eq!(
        st.get_record(&id, "multi.example", RecordKind::A).unwrap(),
        Some(DnsRecord::A("1.2.3.4".into()))
    );

    // Unregister removes one kind only.
    tr.apply(
        &SignedTx::sign(
            Transaction::UnregisterRecord {
                registry: id,
                name: "multi.example".into(),
                kind: RecordKind::Cname,
                nonce: 5,
            },
            &owner,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(st
        .get_record(&id, "multi.example", RecordKind::Cname)
        .unwrap()
        .is_none());
    assert!(st
        .get_record(&id, "multi.example", RecordKind::Aaaa)
        .unwrap()
        .is_some());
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
