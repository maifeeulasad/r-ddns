# VM test procedure

Author: Maifee Ul Asad &lt;maifeeulasad@gmail.com&gt;

This document describes how to prove end-to-end that **r-ddns can replace a
host's DNS resolver** by running it on a VM and resolving real traffic
through it. It is written to be safe: at every step there is an automatic
revert path, so a dropped SSH session or a crashing binary cannot leave the
VM without working DNS.

## Context

The previous iteration of this test locked the VM out because the chain-only
resolver returned `NXDOMAIN` for every non-chain name — `apt`, package mirrors,
GitHub, NTP all went dark. The resolver has since been upgraded with
**chain-first, upstream-fallback** behavior (see `ddns-resolver --upstream`),
so when it doesn't know a name it hands the query to a real recursive
resolver instead of pretending the name doesn't exist. Combined with the
deadman timer in `scripts/vm-safety.sh`, this makes the test recoverable
even in the worst case.

## Test topology

```
  developer host (this repo)                 VM (maifeevm@192.168.68.50)
  ────────────────────────────              ──────────────────────────────
                                            127.0.0.1:53  ddns-resolver
   curl / dig                 ──SSH──▶      127.0.0.1:17123 p2p gossip
                                            /etc/resolv.conf -> 127.0.0.1
                                            deadman-at-job: revert in N min
```

There is no cross-host networking of DNS — the resolver listens only on
the VM's loopback. We validate from inside the VM with `dig`, `getent`, and
`curl`. We also validate from the developer host over SSH if needed.

## Prerequisites on the VM

```bash
sudo apt-get update
sudo apt-get install -y dnsutils at jq       # dig, atd, jq
sudo systemctl enable --now atd
```

You also need `cargo` and a recent Rust toolchain if you build on the VM, or
`scp` the pre-built release binaries from the dev host.

## Step 1 — install the binaries on the VM

**Option A — build on the VM:**
```bash
git clone <this-repo> ~/r-ddns && cd ~/r-ddns
cargo build --release -p ddns-cli -p ddns-resolver -p ddns-node
sudo install -m 0755 target/release/ddns          /usr/local/bin/
sudo install -m 0755 target/release/ddns-resolver /usr/local/bin/
sudo install -m 0755 target/release/ddns-node     /usr/local/bin/
```

**Option B — scp from the dev host:**
```bash
# On the dev host:
cargo build --release -p ddns-cli -p ddns-resolver -p ddns-node
scp target/release/ddns{,-resolver,-node} maifeevm@192.168.68.50:/tmp/
# On the VM:
sudo install -m 0755 /tmp/ddns          /usr/local/bin/
sudo install -m 0755 /tmp/ddns-resolver /usr/local/bin/
sudo install -m 0755 /tmp/ddns-node     /usr/local/bin/
```

Also copy the scripts:
```bash
scp scripts/*.sh maifeevm@192.168.68.50:/tmp/
```

## Step 2 — generate an admin key and genesis

```bash
ddns keygen > /tmp/admin.json
bash /tmp/make-genesis.sh /tmp/admin.json r-ddns-vm > /tmp/genesis.json
jq -r .seed_hex /tmp/admin.json > /tmp/admin.seed
chmod 0600 /tmp/admin.seed
```

Everything in `/tmp` is fine because the VM is throwaway. For a persistent
admin, store the seed under `root`-owned perms.

## Step 3 — arm the deadman revert BEFORE touching DNS

```bash
sudo /tmp/vm-safety.sh arm 15
```

This:
1. Backs up `/etc/resolv.conf` to `/root/.ddns-backup/resolv.conf`.
2. Records whether `systemd-resolved` is currently running.
3. Writes `/root/.ddns-backup/revert.sh` that will stop any `ddns-resolver`
   or `ddns-node` process, restore `/etc/resolv.conf`, and restart
   `systemd-resolved` if it had been running.
4. Schedules that revert via `at now + 15 minutes`.

The `at` daemon survives SSH drops, local network loss, and the
`ddns-resolver` crashing — so even if everything else fails, DNS will
restore itself within 15 minutes.

Check it:
```bash
sudo /tmp/vm-safety.sh status
```

Cancel only after the test fully succeeds:
```bash
sudo /tmp/vm-safety.sh cancel
```

## Step 4 — run the resolver (DO NOT edit resolv.conf yet)

```bash
sudo mkdir -p /var/lib/r-ddns && sudo chown "$(whoami)" /var/lib/r-ddns
sudo /usr/local/bin/ddns-resolver \
  --genesis   /tmp/genesis.json \
  --key       /tmp/admin.seed \
  --data      /var/lib/r-ddns \
  --p2p       127.0.0.1:17123 \
  --dns       127.0.0.1:53 \
  --upstream  1.1.1.1:53 \
  --bootstrap r-ddns.local=127.0.0.1 \
  --bootstrap vm.local=192.168.68.50 \
  2>&1 | sudo tee /var/log/ddns-resolver.log &
```

`--upstream 1.1.1.1:53` is the safety feature. Without it this script
refuses to install the resolver as system DNS.

`--bootstrap` seeds two admin-signed registrations at startup: the chain
produces its first block within one block-interval (default 1 s) and
those names are then resolvable.

Give it ~2 s, then confirm the bootstrap landed:

```bash
dig @127.0.0.1 -p 53 r-ddns.local +short
# expected: 127.0.0.1
dig @127.0.0.1 -p 53 vm.local +short
# expected: 192.168.68.50
dig @127.0.0.1 -p 53 example.com +short
# expected: a real IP (upstream forwarded 1.1.1.1 answer)
```

If the third query returns nothing, do **not** continue to step 5 — the
upstream flag isn't wired through. Kill the resolver and retry.

## Step 5 — install r-ddns as the system resolver

```bash
sudo /tmp/vm-install-dns.sh
```

The script:
1. Confirms the safety backup exists (refuses otherwise).
2. Confirms something is listening on UDP/53.
3. Preflights an on-chain lookup (`r-ddns.local`) and an off-chain lookup
   (`example.com`) against `127.0.0.1`. If either fails, it refuses to
   install — this is the exact check that would have caught last time's
   lock-out.
4. Stops `systemd-resolved` and writes `nameserver 127.0.0.1` to
   `/etc/resolv.conf`.
5. Runs post-install sanity checks (`getent hosts`) and, if either
   check fails, calls `vm-safety.sh revert-now` and exits.

## Step 6 — prove it on real traffic

Chain-shadowed resolution:
```bash
curl -v --max-time 5 http://r-ddns.local/
# curl should dial 127.0.0.1 (shown in the "Connected to r-ddns.local
# (127.0.0.1) port 80" line), served by whatever is listening on :80.
```

Off-chain resolution still works:
```bash
curl -s https://example.com/ -o /dev/null -w '%{remote_ip}\n'
# Should print a real example.com IP — proving upstream passthrough.
```

Override a real site by registering it to a local address:
```bash
# From another terminal on the VM, add github.com → 127.0.0.1 via the chain:
# (Re-run ddns-resolver with an extra --bootstrap flag, OR extend the admin
#  tooling to inject at runtime; see the follow-up task list.)
```

## Step 7 — tear down

Succeed-path teardown (cancel the auto-revert, then revert by hand):
```bash
sudo /tmp/vm-safety.sh cancel
sudo /tmp/vm-safety.sh revert-now
sudo pkill -f ddns-resolver
```

Failure-path: do nothing. The deadman job fires automatically.

## What the test proves

- The chain-based DNS is sufficient for real HTTP traffic (via `curl`).
- A name can be registered through admin-signed transactions and resolved
  through a system-level DNS call (`getent`, `dig`, `curl`) — same path
  the OS uses for every other lookup.
- The resolver coexists with the real DNS: names not on-chain still work
  because the resolver forwards to an upstream recursor.
- Admin-only control is enforced: only the holder of the genesis admin
  seed can produce `CreateRegistry` / `BackfillRegistry` blocks.
- Finally, the whole operation is reversible on a timer, so a prototype
  can be tested in production-like conditions without bricking the host.
