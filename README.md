# r-ddns

**Author:** Maifee Ul Asad &lt;maifeeulasad@gmail.com&gt;

A Rust-based distributed DNS system backed by a purpose-built, authoritative-but-distributed blockchain.
The chain exists solely to order and anchor DNS state; it carries no token, no gas, no economic layer.

## Scope

- Rust workspace with clear OOP layering (traits as interfaces, structs as implementations).
- A small PoA-style blockchain whose sole job is to serve this DNS system.
- Admin-controlled distribution: only admins may deploy, edit, or backfill registries.
  Non-admin peers may still join, replicate state, and resolve queries — they "shine" by
  participating in propagation and resolution without unilateral write power.
- A real DNS resolver (UDP/TCP :53) that serves answers from on-chain state.

## Collaboration note

Parts of the implementation in this repository were produced with the assistance of
Anthropic's **Claude Opus 4.7** model, under the author's direction. All design,
ideation, and final review are by Maifee Ul Asad.

## Workspace layout

```
crates/
  ddns-crypto/      ed25519 keys, hashing, addresses
  ddns-chain/       block/tx/state types, storage, state transitions
  ddns-consensus/   PoA authority-set consensus
  ddns-p2p/         libp2p gossip for txs + blocks
  ddns-node/        node binary: chain + p2p + RPC
  ddns-resolver/    DNS server binary (:53) serving on-chain state
  ddns-cli/         admin & user CLI (keygen, sign, submit, resolve)
```

## Status

Work in progress. See mini-commits on `main` for the build order.

## License

MIT — see [LICENSE](LICENSE).
