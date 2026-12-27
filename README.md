# r-ddns

**Author:** Maifee Ul Asad &lt;maifeeulasad@gmail.com&gt;

A Rust-based distributed DNS system backed by a purpose-built, authoritative-but-distributed
blockchain. The chain exists solely to order and anchor DNS state; it carries no token, no gas,
no economic layer.

## Design in one page

| Layer | Crate | Role |
|---|---|---|
| Crypto | `ddns-crypto` | ed25519 keys, SHA-256 hashing, 20-byte `Address`, `Signer` trait. |
| Chain  | `ddns-chain`  | `Transaction` / `SignedTx` / `Block` / `Genesis` + `StateView`/`StateMut` (MemState + SledState) + `StateTransition` (single choke point for role enforcement). |
| Consensus | `ddns-consensus` | `ConsensusEngine` trait + round-robin `PoaEngine` + `Blockchain<S,E>` driver. |
| P2P    | `ddns-p2p`    | `Network` trait + `TcpGossip` implementation (length-prefixed bincode frames, flood gossip, LRU dedup). |
| Node   | `ddns-node`   | Composes chain + consensus + p2p + mempool; proposes blocks when this node is the current PoA proposer. |
| DNS    | `ddns-resolver` | `DomainResolver` trait + `ChainResolver` + minimal UDP DNS responder (hickory-proto). |
| CLI    | `ddns-cli`    | `ddns` binary: keygen, address, local demo. |
| Bench  | `ddns-bench`  | Rust benchmark harness emitting a JSON report shaped like the prior Hardhat `benchmark-results.json`. |

## Admin control model

Admins own the network. Others can still participate without breaking that guarantee:

- **Admins** (declared in `Genesis.admins`, the *only* place admin identities enter the system)
  are the sole issuers of `CreateRegistry`, `DeleteRegistry`, `BackfillRegistry`. This is
  enforced in `StateTransition::apply`, the single file where every tx is authorized.
- **Authorities** (`Genesis.authorities`) are the PoA block-production set. By default they are
  the admins; configurable independently.
- **Registry owners** receive a registry from an admin and then control its domains (register /
  update / unregister) without further admin intervention.
- **Peers** (anyone else) can join the gossip overlay, sync blocks, verify, and serve DNS
  resolutions — they just can't produce admin-only txs.

## Collaboration note

Parts of the implementation in this repository were produced with the assistance of Anthropic's
**Claude Opus 4.7** model, under the author's direction. All design, ideation, and final review
are by Maifee Ul Asad.

## Build

```bash
cargo build --release
```

Builds all seven crates plus the `ddns-bench` harness. Tested on Rust 1.75+.

## Quickstart: single-node demo

```bash
cargo run -q -p ddns-cli -- demo-local
```

Spins up an in-memory chain, seats one admin + one registry owner, produces two blocks
(`CreateRegistry` then `RegisterDomain`), and prints the resolved IP.

## Quickstart: devnet with gossip + DNS

```bash
# 1. Generate an admin key.
cargo run -q -p ddns-cli -- keygen > admin.json
jq -r .seed_hex   admin.json > admin.seed
jq -r .pubkey_hex admin.json > admin.pub

# 2. Build a genesis.json by hand (or in a script) with:
#    {
#      "chain_id": "r-ddns-devnet",
#      "timestamp_ms": 0,
#      "admins":      [ "<admin.pub hex>" ],
#      "authorities": [ "<admin.pub hex>" ]
#    }

# 3. Run a node + DNS resolver in one process.
cargo run -q -p ddns-resolver -- \
  --genesis genesis.json --key admin.seed \
  --data ./data --p2p 127.0.0.1:17123 --dns 127.0.0.1:5353

# 4. Query it.
dig @127.0.0.1 -p 5353 your-registered.example
```

Second nodes dial the first with `--bootnode 127.0.0.1:17123`.

## Benchmarks

```bash
cargo run --release -p ddns-bench
```

Writes `benchmark-results.json` whose sections match the prior Hardhat harness
(`Distributed-DNS/code/test/Benchmark.ts`) for direct side-by-side comparison.

## Testing

```bash
cargo test --workspace
```

Coverage spans crypto round-trips, role enforcement, state transitions, PoA lifecycle,
two-node gossip propagation, and the chain-backed DNS resolver.

## VM test / real-traffic proof

See [docs/vm-test.md](docs/vm-test.md) for the full procedure that
installs r-ddns as the VM's system DNS resolver (safely, with an
auto-revert deadman timer) and proves it on real `curl` traffic.
Supporting scripts live in [`scripts/`](scripts/):

- `vm-safety.sh` arms a time-boxed revert via `atd` before DNS is touched.
- `vm-install-dns.sh` points `/etc/resolv.conf` at r-ddns only after
  preflight checks pass; auto-reverts if post-install sanity fails.
- `make-genesis.sh` builds a one-admin genesis.json from a keygen output.

## License

MIT — see [LICENSE](LICENSE).
