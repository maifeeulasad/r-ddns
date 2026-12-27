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

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use ddns_chain::{DnsRecord, RecordKind};
use hickory_proto::op::{Header, Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, TXT};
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

        let qname = q.name().to_string();
        let name = qname.trim_end_matches('.').to_string();

        let kind = match q.query_type() {
            RecordType::A => Some(RecordKind::A),
            RecordType::AAAA => Some(RecordKind::Aaaa),
            RecordType::CNAME => Some(RecordKind::Cname),
            RecordType::TXT => Some(RecordKind::Txt),
            _ => None, // any other type → defer to upstream
        };
        let Some(kind) = kind else {
            continue;
        };

        let hits = resolver.resolve_records(&name, kind);
        let fqdn = Name::from_utf8(&qname).map_err(|e| anyhow!("name: {e}"))?;
        for rec in hits {
            match rec {
                DnsRecord::A(ip) => {
                    let Ok(IpAddr::V4(v4)) = IpAddr::from_str(&ip) else {
                        debug!(?ip, "skip malformed A");
                        continue;
                    };
                    resp.add_answer(Record::from_rdata(
                        fqdn.clone(),
                        TTL,
                        RData::A(A(v4)),
                    ));
                    chain_hit = true;
                }
                DnsRecord::Aaaa(ip) => {
                    let Ok(IpAddr::V6(v6)) = IpAddr::from_str(&ip) else {
                        debug!(?ip, "skip malformed AAAA");
                        continue;
                    };
                    resp.add_answer(Record::from_rdata(
                        fqdn.clone(),
                        TTL,
                        RData::AAAA(AAAA(Ipv6Addr::from(v6.octets()))),
                    ));
                    chain_hit = true;
                }
                DnsRecord::Cname(target) => {
                    let Ok(tgt) = Name::from_utf8(&target) else {
                        debug!(?target, "skip malformed CNAME");
                        continue;
                    };
                    resp.add_answer(Record::from_rdata(
                        fqdn.clone(),
                        TTL,
                        RData::CNAME(CNAME(tgt)),
                    ));
                    chain_hit = true;
                }
                DnsRecord::Txt(text) => {
                    // RFC-1035 §3.3.14: each <character-string> ≤ 255 bytes.
                    let parts: Vec<String> = text
                        .as_bytes()
                        .chunks(255)
                        .map(|c| String::from_utf8_lossy(c).into_owned())
                        .collect();
                    resp.add_answer(Record::from_rdata(
                        fqdn.clone(),
                        TTL,
                        RData::TXT(TXT::new(parts)),
                    ));
                    chain_hit = true;
                }
            }
        }
    }

    if chain_hit {
        return resp.to_bytes().map_err(|e| anyhow!("encode: {e}"));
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
