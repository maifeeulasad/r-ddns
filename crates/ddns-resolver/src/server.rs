// Minimal DNS server: UDP listener answering A queries from chain state.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// The server owns an `Arc<dyn DomainResolver>`. For each inbound query:
//   - parse with hickory-proto
//   - for every A question, call resolver.resolve_all(domain)
//   - build a response message with those records (parsed IPv4 only)
//   - send it back
//
// TCP support is kept small and optional; UDP is the common path.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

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

pub struct DnsServer {
    listen: SocketAddr,
    resolver: Arc<dyn DomainResolver>,
}

impl DnsServer {
    pub fn new(listen: SocketAddr, resolver: Arc<dyn DomainResolver>) -> Self {
        DnsServer { listen, resolver }
    }

    /// Bind and serve forever.
    pub async fn run(self) -> Result<()> {
        let sock = Arc::new(UdpSocket::bind(self.listen).await?);
        info!(listen = %self.listen, "dns udp listening");
        let resolver = self.resolver.clone();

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
                match handle_query(&bytes, resolver.as_ref()) {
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

fn handle_query(bytes: &[u8], resolver: &dyn DomainResolver) -> Result<Vec<u8>> {
    let req = Message::from_bytes(bytes).map_err(|e| anyhow!("decode: {e}"))?;

    let mut resp = Message::new();
    let mut header = Header::new();
    header.set_id(req.id());
    header.set_message_type(MessageType::Response);
    header.set_op_code(OpCode::Query);
    header.set_recursion_desired(req.recursion_desired());
    header.set_recursion_available(false);
    header.set_authoritative(true);
    resp.set_header(header);

    for q in req.queries() {
        resp.add_query(q.clone());

        let name = q.name().to_string();
        let domain = name.trim_end_matches('.').to_string();

        if q.query_type() != RecordType::A {
            resp.set_response_code(ResponseCode::NotImp);
            continue;
        }

        let hits = resolver.resolve_all(&domain);
        if hits.is_empty() {
            resp.set_response_code(ResponseCode::NXDomain);
            continue;
        }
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
        }
    }

    resp.to_bytes().map_err(|e| anyhow!("encode: {e}"))
}
