# r-ddns multi-type records — VM run proof

Date: 2026-12-27T06:52:51Z
VM: 192.168.68.55 (6.17.0-22-generic x86_64)
Resolver listening: 127.0.0.1:5354

## dig A
web.local.		30	IN	A	192.168.68.55

## dig AAAA
multi.example.		30	IN	AAAA	2001:db8::7

## dig CNAME
www.web.local.		30	IN	CNAME	web.local.

## dig TXT
web.local.		30	IN	TXT	"v=r-ddns1 vm-proof"

## upstream passthrough (example.com, non-chain)
172.66.147.243
104.20.23.154

## curl via chain-resolved A
chain says web.local -> 192.168.68.55
HTTP 200  via IP 192.168.68.55  size 152B  time 0.001033s

## chain head heartbeat
2026-12-27T06:52:41.118182Z  INFO ddns_resolver: heartbeat status={"author":"Maifee Ul Asad <maifeeulasad@gmail.com>","chain_id":"r-ddns-vm","head_hash":"baec1660633836e3fad84a666511f351d33f61ec1e642b115667daa3f3974127","head_height":1,"mempool_len":0,"p2p_listen":"127.0.0.1:17123","peer_count":0,"pubkey":"40de5b001f17164477b98adea40ed276f35a380f5d98455aa788f6e6db242d07","registries":1}
2026-12-27T06:52:46.183132Z  INFO ddns_resolver: heartbeat status={"author":"Maifee Ul Asad <maifeeulasad@gmail.com>","chain_id":"r-ddns-vm","head_hash":"baec1660633836e3fad84a666511f351d33f61ec1e642b115667daa3f3974127","head_height":1,"mempool_len":0,"p2p_listen":"127.0.0.1:17123","peer_count":0,"pubkey":"40de5b001f17164477b98adea40ed276f35a380f5d98455aa788f6e6db242d07","registries":1}
2026-12-27T06:52:51.190216Z  INFO ddns_resolver: heartbeat status={"author":"Maifee Ul Asad <maifeeulasad@gmail.com>","chain_id":"r-ddns-vm","head_hash":"baec1660633836e3fad84a666511f351d33f61ec1e642b115667daa3f3974127","head_height":1,"mempool_len":0,"p2p_listen":"127.0.0.1:17123","peer_count":0,"pubkey":"40de5b001f17164477b98adea40ed276f35a380f5d98455aa788f6e6db242d07","registries":1}
