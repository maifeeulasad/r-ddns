// Minimal DNS server: UDP listener answering A queries from chain state,
// with optional upstream passthrough for non-chain names.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// Flow per inbound UDP query:
//   1. Parse the request with hickory-proto.
//   2. For every A question, call `resolver.resolve_all(domain)`.
//   3. If at least one question had an on-chain hit → answer from chain
//      (authoritative=true).
//   4. Otherwise, if an upstream resolver is configured → forward the
//      ORIGINAL packet bytes to upstream, return upstream's reply with
//      recursion_available=true. This keeps the VM's internet alive when
//      we're installed as the system resolver.
//   5. Otherwise return NXDOMAIN.
//
// Rationale: without (4) this resolver cannot safely replace a system
// DNS. A single misconfiguration or unreachable chain peer would blackhole
// every lookup on the host.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use hickory_proto::op::{Header, Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

use crate::resolver::DomainResolver;

const MAX_UDP_PACKET: usize = 1232;
const TTL: u32 = 30;
const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(2_500);

pub struct DnsServer {
    listen: SocketAddr,
    resolver: Arc<dyn DomainResolver>,
    upstream: Option<SocketAddr>,
}

impl DnsServer {
    pub fn new(listen: SocketAddr, resolver: Arc<dyn DomainResolver>) -> Self {
        DnsServer { listen, resolver, upstream: None }
    }

    /// Enable upstream passthrough for non-chain queries.
    /// Omit to serve chain-only (safe for isolated tests, unsafe for
    /// system-DNS replacement).
    pub fn with_upstream(mut self, up: SocketAddr) -> Self {
        self.upstream = Some(up);
        self
    }

    /// Bind and serve forever.
    pub async fn run(self) -> Result<()> {
        let sock = Arc::new(UdpSocket::bind(self.listen).await?);
        info!(
            listen = %self.listen,
            upstream = ?self.upstream,
            "dns udp listening",
        );
        let resolver = self.resolver.clone();
        let upstream = self.upstream;

        let mut buf = vec![0u8; MAX_UDP_PACKET];
        loop {
            let (n, from) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    warn!(error = %e, "udp recv");
                    continue;
                }
            };
            let bytes = buf[..n].to_vec();
            let sock = sock.clone();
            let resolver = resolver.clone();
            tokio::spawn(async move {
                match handle_query(&bytes, resolver.as_ref(), upstream).await {
                    Ok(resp) => {
                        if let Err(e) = sock.send_to(&resp, from).await {
                            warn!(error = %e, "udp send");
                        }
                    }
                    Err(e) => {
                        debug!(error = %e, "query handling");
                    }
                }
            });
        }
    }
}

async fn handle_query(
    bytes: &[u8],
    resolver: &dyn DomainResolver,
    upstream: Option<SocketAddr>,
) -> Result<Vec<u8>> {
    let req = Message::from_bytes(bytes).map_err(|e| anyhow!("decode: {e}"))?;

    let mut chain_hit = false;
    let mut resp = Message::new();
    let mut header = Header::new();
    header.set_id(req.id());
    header.set_message_type(MessageType::Response);
    header.set_op_code(OpCode::Query);
    header.set_recursion_desired(req.recursion_desired());
    header.set_recursion_available(upstream.is_some());
    header.set_authoritative(true);
    resp.set_header(header);

    for q in req.queries() {
        resp.add_query(q.clone());

        let name = q.name().to_string();
        let domain = name.trim_end_matches('.').to_string();

        if q.query_type() != RecordType::A {
            // Non-A: let upstream handle it if available; else NotImp.
            continue;
        }

        let hits = resolver.resolve_all(&domain);
        for ip in hits {
            let parsed = match IpAddr::from_str(&ip) {
                Ok(IpAddr::V4(v4)) => v4,
                _ => {
                    debug!(ip, "skip non-v4");
                    continue;
                }
            };
            let fqdn = Name::from_utf8(&name).map_err(|e| anyhow!("name: {e}"))?;
            let rec = Record::from_rdata(fqdn, TTL, RData::A(A(Ipv4Addr::from(parsed.octets()))));
            resp.add_answer(rec);
            chain_hit = true;
        }
    }

    if chain_hit {
        return resp.to_bytes().map_err(|e| anyhow!("encode: {e}"))
            .map(|b| b);
    }

    // No chain hits. Fall back to upstream if configured.
    if let Some(up) = upstream {
        match forward_upstream(bytes, up).await {
            Ok(upstream_reply) => return Ok(upstream_reply),
            Err(e) => {
                warn!(error = %e, upstream = %up, "upstream forward failed");
                // Fall through to SERVFAIL — do NOT fabricate NXDOMAIN, which
                // would be cached by clients as "this name doesn't exist".
                let mut h = *resp.header();
                h.set_response_code(ResponseCode::ServFail);
                resp.set_header(h);
                return resp.to_bytes().map_err(|e| anyhow!("encode: {e}"));
            }
        }
    }

    // No upstream configured: authoritative NXDOMAIN.
    let mut h = *resp.header();
    h.set_response_code(ResponseCode::NXDomain);
    resp.set_header(h);
    resp.to_bytes().map_err(|e| anyhow!("encode: {e}"))
}

async fn forward_upstream(query_bytes: &[u8], upstream: SocketAddr) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(upstream).await?;
    sock.send(query_bytes).await?;

    let mut buf = vec![0u8; MAX_UDP_PACKET];
    let n = tokio::time::timeout(UPSTREAM_TIMEOUT, sock.recv(&mut buf))
        .await
        .map_err(|_| anyhow!("upstream timeout"))??;
    Ok(buf[..n].to_vec())
}
