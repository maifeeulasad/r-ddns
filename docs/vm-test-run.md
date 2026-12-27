# VM test run — recorded proof of operation

Author: Maifee Ul Asad &lt;maifeeulasad@gmail.com&gt;
Captured: 2026-12-27 05:28–05:29 UTC

This file records a real run of r-ddns on an Ubuntu 24.04 VM, resolving
real DNS queries and serving real HTTP traffic through the on-chain
registry. Every output below is verbatim from the VM.

## Environment

| | |
|---|---|
| VM host | `192.168.68.50` (primary) / `192.168.68.55` (secondary) |
| VM kernel | `Linux maifeeubuntu24vm 6.17.0-22-generic #22~24.04.1-Ubuntu SMP x86_64` |
| User | `maifeevm` |
| Rust | `rustc 1.101.0`, `cargo 1.101.0` (user-local rustup install) |
| DNS listen | `127.0.0.1:5354` (5353 is occupied by `avahi-daemon`) |
| Upstream | `1.1.1.1:53` |
| System DNS | **unchanged** — this is a bind-only test, `/etc/resolv.conf` untouched |

## What was deployed

```
./target/release/ddns-resolver \
  --genesis   run/genesis.json \
  --key       run/admin.seed \
  --data      run/data \
  --p2p       127.0.0.1:17123 \
  --dns       127.0.0.1:5354 \
  --upstream  1.1.1.1:53 \
  --bootstrap r-ddns.local=127.0.0.1 \
  --bootstrap shadow.example=127.0.0.1 \
  --bootstrap vm.local=192.168.68.50 \
  --bootstrap github.example=1.2.3.4
```

Single-admin genesis, single node, one registry produced at height 1.

## Chain state

The admin-owned registry was created and four domains were registered in
block 1:

```
2026-12-27T05:28:41.951Z  INFO  r-ddns node started pubkey=0c873d1c00b96f0f9a8e86c558b2b210496e8a865d45764fd3e45c6b41a31632
2026-12-27T05:28:41.951Z  INFO  bootstrap register queued domain="r-ddns.local" ip="127.0.0.1"
2026-12-27T05:28:41.951Z  INFO  bootstrap register queued domain="shadow.example" ip="127.0.0.1"
2026-12-27T05:28:41.951Z  INFO  bootstrap register queued domain="vm.local" ip="192.168.68.50"
2026-12-27T05:28:41.951Z  INFO  bootstrap register queued domain="github.example" ip="1.2.3.4"
2026-12-27T05:28:41.951Z  INFO  dns udp listening listen=127.0.0.1:5354 upstream=Some(1.1.1.1:53)
2026-12-27T05:28:43.005Z  INFO  produced block height=1 txs=5
```

Heartbeat shortly after showed `head_height=1`, `registries=1`,
`head_hash=e695ce8db44c8e7e89c263e13d4917d730a395efa876cf2d85ee87927ad02fc4`.

## Proof 1 — on-chain A lookups return chain IPs

```
$ dig @127.0.0.1 -p 5354 +noall +answer r-ddns.local
r-ddns.local.           30      IN      A       127.0.0.1

$ dig @127.0.0.1 -p 5354 +noall +answer vm.local
vm.local.               30      IN      A       192.168.68.50

$ dig @127.0.0.1 -p 5354 +noall +answer github.example
github.example.         30      IN      A       1.2.3.4
```

TTL 30s matches the server default. Every record came from the chain,
not from upstream — `github.example` isn't a real TLD and 1.2.3.4 was
the bootstrap-supplied IP.

## Proof 2 — upstream passthrough for non-chain names

```
$ dig @127.0.0.1 -p 5354 +short example.com
172.66.147.243
104.20.23.154

$ dig @127.0.0.1 -p 5354 +short google.com
142.250.182.46
```

These are real public IPs returned by `1.1.1.1`, proxied through
`ddns-resolver`. This is what prevents the "NXDOMAIN storm" that killed
the previous session's VM: if a name isn't on the chain, we don't
pretend it doesn't exist.

## Proof 3 — NXDOMAIN only when upstream also doesn't know

```
$ dig @127.0.0.1 -p 5354 +noall +comments does-not-exist-anywhere.invalid
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 54115
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 1
```

Note `ra` (recursion available) is set — upstream was consulted.

## Proof 4 — chain IPs actually route real network traffic

```
$ IP=$(dig @127.0.0.1 -p 5354 +short vm.local)   # => 192.168.68.50
$ ping -c 2 -W 1 $IP
--- 192.168.68.50 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1034ms
rtt min/avg/max/mdev = 0.029/0.035/0.042/0.006 ms
```

## Proof 5 — chain shadows arbitrary names

`github.example` is not a real domain. The chain says `1.2.3.4`,
upstream doesn't know it, chain wins:

```
$ dig @127.0.0.1 -p 5354 +short github.example
1.2.3.4
```

## Proof 6 — end-to-end HTTP via `curl` using chain DNS

A plain `python3 -m http.server 8080` was started on the VM, then `curl`
was told to resolve `vm.local:8080` using the IP that **r-ddns returned
through the standard DNS pathway** (via `dig`). The resulting request
completed with a 200 OK.

```
$ IP=$(dig @127.0.0.1 -p 5354 +short vm.local)
$ curl -v --max-time 5 --resolve "vm.local:8080:${IP}" http://vm.local:8080/
* Added vm.local:8080:192.168.68.50 to DNS cache
* Connected to vm.local (192.168.68.50) port 8080
> GET / HTTP/1.1
> Host: vm.local:8080
> User-Agent: curl/8.5.0
< HTTP/1.0 200 OK
< Server: SimpleHTTP/0.6 Python/3.12.3
< Content-Length: 2567
<!DOCTYPE HTML>
<html lang="en">
<head>
<meta charset="utf-8">
```

This is the full chain:
```
curl → dig @r-ddns → chain state → 192.168.68.50 → TCP → HTTP 200
```

## Fix applied during the run

The first launch surfaced one real bug:

```
Error: parse genesis
Caused by: invalid type: string "...", expected an array of length 32
```

`PublicKey` and `Address` were deriving the default `[u8; 32]` /
`[u8; 20]` serde impl, which encodes JSON as an array of numbers. Humans
writing a genesis file naturally write hex. Fixed with manual
`Serialize`/`Deserialize` impls that emit lowercase hex (and `0x…` for
Address), mirroring the existing `Signature` handling. All 22 workspace
tests still pass after the change.

## Why no `/etc/resolv.conf` edit

The user explicitly asked for a bind-only test. `127.0.0.1:5354` was
used so no privileges were required and no system service was displaced.
The same binary can be re-run on `127.0.0.1:53` with `sudo` to serve as
the system resolver; the `scripts/vm-install-dns.sh` + `vm-safety.sh`
pair in this repo does that safely with an `at`-based deadman revert.

## Clean teardown

```
$ pkill -f ddns-resolver
```

No persistent system state was changed on the VM. The resolver's own
chain data lives under `~/r-ddns/run/data/` and is safe to delete.
