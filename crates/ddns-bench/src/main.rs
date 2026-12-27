// r-ddns benchmark harness.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// Produces a benchmark-results.json file whose shape mirrors the prior
// Hardhat benchmark (Distributed-DNS/code/test/Benchmark.ts) so numbers
// line up for side-by-side comparison in the article.
//
// Sections:
//   1. opCost       — microseconds per op (analogous to gas-cost section)
//   2. latency      — avg/min/max for register + resolve
//   3. scalability  — domain scaling and registry scaling

use std::time::Instant;

use anyhow::Result;
use rand::seq::SliceRandom;
use serde_json::{json, Value};

use ddns_chain::{
    registry::RegistryId, Genesis, SignedTx, SledState, StateView, Transaction,
};
use ddns_consensus::{Blockchain, PoaEngine};
use ddns_crypto::{Address, KeyPair};

type Chain = Blockchain<SledState, PoaEngine>;

fn fresh_chain() -> (Chain, KeyPair) {
    let tmp = tempfile::TempDir::new().unwrap();
    // Leak so sled files persist for the chain's lifetime; the dir is
    // cleaned up when the process exits.
    let path = Box::leak(Box::new(tmp)).path().join("state");
    let state = SledState::open(path).unwrap();
    let admin = KeyPair::generate();
    let g = Genesis::new("r-ddns-bench", 0)
        .with_admin(admin.public())
        .with_authority(admin.public());
    let chain = Blockchain::new(g, state, PoaEngine::new()).unwrap();
    (chain, admin)
}

fn now_ms(h: u64) -> i64 {
    h as i64
}

fn create_registry(chain: &Chain, admin: &KeyPair, owner_addr: Address, nonce: u64) {
    let tx = SignedTx::sign(
        Transaction::CreateRegistry { owner: owner_addr, nonce },
        admin,
    )
    .unwrap();
    chain
        .produce_block(vec![tx], now_ms(chain.head_height() + 1), admin)
        .unwrap();
}

fn section_1_op_cost() -> Value {
    let (chain, admin) = fresh_chain();
    let owner = KeyPair::generate();
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);

    let t = Instant::now();
    create_registry(&chain, &admin, owner_addr, 0);
    let registry_creation_us = t.elapsed().as_micros();

    let t = Instant::now();
    let tx = SignedTx::sign(
        Transaction::RegisterDomain {
            registry: id,
            domain: "example.com".into(),
            ip: "192.168.1.1".into(),
            nonce: 0,
        },
        &owner,
    )
    .unwrap();
    chain
        .produce_block(vec![tx], now_ms(chain.head_height() + 1), &admin)
        .unwrap();
    let domain_registration_us = t.elapsed().as_micros();

    let t = Instant::now();
    let tx = SignedTx::sign(
        Transaction::UpdateDomain {
            registry: id,
            domain: "example.com".into(),
            new_ip: "192.168.1.2".into(),
            nonce: 1,
        },
        &owner,
    )
    .unwrap();
    chain
        .produce_block(vec![tx], now_ms(chain.head_height() + 1), &admin)
        .unwrap();
    let domain_update_us = t.elapsed().as_micros();

    let t = Instant::now();
    let _ = chain.state.get_domain(&id, "example.com").unwrap();
    let domain_resolution_us = t.elapsed().as_micros();

    let t = Instant::now();
    let tx = SignedTx::sign(
        Transaction::UnregisterDomain {
            registry: id,
            domain: "example.com".into(),
            nonce: 2,
        },
        &owner,
    )
    .unwrap();
    chain
        .produce_block(vec![tx], now_ms(chain.head_height() + 1), &admin)
        .unwrap();
    let domain_deletion_us = t.elapsed().as_micros();

    json!({
        "unit_us": {
            "registry_creation":   registry_creation_us,
            "domain_registration": domain_registration_us,
            "domain_update":       domain_update_us,
            "domain_resolution":   domain_resolution_us,
            "domain_deletion":     domain_deletion_us,
        }
    })
}

fn section_2_latency() -> Value {
    let (chain, admin) = fresh_chain();
    let owner = KeyPair::generate();
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);
    create_registry(&chain, &admin, owner_addr, 0);

    let mut reg_us: Vec<u128> = Vec::new();
    for i in 0..10 {
        let t = Instant::now();
        let tx = SignedTx::sign(
            Transaction::RegisterDomain {
                registry: id,
                domain: format!("domain{i}.com"),
                ip: format!("192.168.1.{i}"),
                nonce: i,
            },
            &owner,
        )
        .unwrap();
        chain
            .produce_block(vec![tx], now_ms(chain.head_height() + 1), &admin)
            .unwrap();
        reg_us.push(t.elapsed().as_micros());
    }

    let mut res_us: Vec<u128> = Vec::new();
    for _ in 0..100 {
        let t = Instant::now();
        let _ = chain.state.get_domain(&id, "domain0.com").unwrap();
        res_us.push(t.elapsed().as_micros());
    }

    fn summarize(v: &[u128]) -> Value {
        let min = *v.iter().min().unwrap_or(&0);
        let max = *v.iter().max().unwrap_or(&0);
        let avg = v.iter().sum::<u128>() / (v.len() as u128).max(1);
        json!({ "avg_us": avg, "min_us": min, "max_us": max, "n": v.len() })
    }

    json!({
        "registration": summarize(&reg_us),
        "resolution":   summarize(&res_us),
    })
}

fn section_3_scalability() -> Value {
    // ---------- domain scaling (one registry, growing domain count) --------
    let (chain, admin) = fresh_chain();
    let owner = KeyPair::generate();
    let owner_addr = Address::from_public_key(&owner.public());
    let id = RegistryId::new(owner_addr);
    create_registry(&chain, &admin, owner_addr, 0);

    let test_counts = [10u64, 50, 100, 1_000, 10_000];
    let mut domain_scaling = Vec::new();
    let mut total_registered: u64 = 0;
    let mut nonce: u64 = 0;

    for &count in &test_counts {
        let to_register = count - total_registered;
        let start = Instant::now();
        for i in total_registered..count {
            let tx = SignedTx::sign(
                Transaction::RegisterDomain {
                    registry: id,
                    domain: format!("scale{i}.com"),
                    ip: format!("10.0.{}.{}", i / 256, i % 256),
                    nonce,
                },
                &owner,
            )
            .unwrap();
            nonce += 1;
            chain
                .produce_block(vec![tx], now_ms(chain.head_height() + 1), &admin)
                .unwrap();
        }
        let registration_ms = start.elapsed().as_millis();
        total_registered = count;

        let mut rng = rand::thread_rng();
        let indices: Vec<u64> = (0..count).collect();
        let sample: Vec<u64> = indices.choose_multiple(&mut rng, 10).copied().collect();
        let res_start = Instant::now();
        for i in sample {
            let _ = chain.state.get_domain(&id, &format!("scale{i}.com")).unwrap();
        }
        let avg_res_us = res_start.elapsed().as_micros() / 10;

        domain_scaling.push(json!({
            "domain_count":            count,
            "registration_total_ms":   registration_ms,
            "avg_registration_us":     registration_ms as u128 * 1_000 / to_register.max(1) as u128,
            "avg_resolution_us":       avg_res_us,
        }));
    }

    // ---------- registry scaling (shared domain across N registries) -------
    let registry_counts = [2u64, 5, 10, 100];
    let mut registry_scaling = Vec::new();
    for &regn in &registry_counts {
        let (chain, admin) = fresh_chain();
        let mut owners: Vec<KeyPair> = Vec::new();
        let mut ids: Vec<RegistryId> = Vec::new();
        for i in 0..regn {
            let o = KeyPair::generate();
            let addr = Address::from_public_key(&o.public());
            create_registry(&chain, &admin, addr, i);
            let id = RegistryId::new(addr);
            let tx = SignedTx::sign(
                Transaction::RegisterDomain {
                    registry: id,
                    domain: "shared.com".into(),
                    ip: format!("10.0.0.{}", i % 256),
                    nonce: 0,
                },
                &o,
            )
            .unwrap();
            chain
                .produce_block(vec![tx], now_ms(chain.head_height() + 1), &admin)
                .unwrap();
            owners.push(o);
            ids.push(id);
        }

        // Cross-registry resolution: iterate every registry for "shared.com".
        let mut times = Vec::new();
        for _ in 0..20 {
            let t = Instant::now();
            for id in &ids {
                let _ = chain.state.get_domain(id, "shared.com").unwrap();
            }
            times.push(t.elapsed().as_micros());
        }
        let avg = times.iter().sum::<u128>() / times.len() as u128;
        registry_scaling.push(json!({
            "registry_count":          regn,
            "avg_cross_resolution_us": avg,
        }));
    }

    json!({
        "domain_scaling":   domain_scaling,
        "registry_scaling": registry_scaling,
    })
}

fn main() -> Result<()> {
    eprintln!("[r-ddns bench] section 1: op cost");
    let s1 = section_1_op_cost();
    eprintln!("[r-ddns bench] section 2: latency");
    let s2 = section_2_latency();
    eprintln!("[r-ddns bench] section 3: scalability");
    let s3 = section_3_scalability();

    let out = json!({
        "author": "Maifee Ul Asad <maifeeulasad@gmail.com>",
        "harness": "r-ddns benchmark (Rust, native chain)",
        "op_cost":      s1,
        "latency":      s2,
        "scalability":  s3,
    });

    let pretty = serde_json::to_string_pretty(&out)?;
    println!("{pretty}");
    std::fs::write("benchmark-results.json", pretty)?;
    eprintln!("[r-ddns bench] wrote benchmark-results.json");
    Ok(())
}
