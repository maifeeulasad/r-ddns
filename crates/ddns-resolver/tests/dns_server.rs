// Integration test for the DNS server: chain-hit + upstream fallback.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use tokio::net::UdpSocket;

use ddns_resolver::{DnsServer, DomainResolver};

/// Hand-rolled stub resolver with a static map.
struct StubResolver {
    entries: std::collections::HashMap<String, String>,
}

impl DomainResolver for StubResolver {
    fn resolve(&self, domain: &str) -> Option<String> {
        self.entries.get(domain).cloned()
    }
    fn resolve_all(&self, domain: &str) -> Vec<String> {
        self.resolve(domain).into_iter().collect()
    }
}

/// Stub upstream: answers everything with 9.9.9.9.
async fn run_fake_upstream(addr: SocketAddr) {
    let sock = UdpSocket::bind(addr).await.unwrap();
    let mut buf = vec![0u8; 1232];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await.unwrap();
        let req = Message::from_bytes(&buf[..n]).unwrap();
        let mut resp = Message::new();
        let mut h = hickory_proto::op::Header::new();
        h.set_id(req.id());
        h.set_message_type(MessageType::Response);
        h.set_op_code(OpCode::Query);
        h.set_response_code(ResponseCode::NoError);
        resp.set_header(h);
        for q in req.queries() {
            resp.add_query(q.clone());
            let name = q.name().clone();
            resp.add_answer(Record::from_rdata(
                name,
                30,
                RData::A(A(Ipv4Addr::new(9, 9, 9, 9))),
            ));
        }
        let out = resp.to_bytes().unwrap();
        let _ = sock.send_to(&out, from).await;
    }
}

async fn query(server: SocketAddr, name: &str) -> Message {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(server).await.unwrap();
    let mut req = Message::new();
    let mut h = hickory_proto::op::Header::new();
    h.set_id(42);
    h.set_op_code(OpCode::Query);
    h.set_recursion_desired(true);
    h.set_message_type(MessageType::Query);
    req.set_header(h);
    let mut q = Query::new();
    q.set_name(Name::from_utf8(name).unwrap());
    q.set_query_type(RecordType::A);
    req.add_query(q);
    sock.send(&req.to_bytes().unwrap()).await.unwrap();
    let mut buf = vec![0u8; 1232];
    let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    Message::from_bytes(&buf[..n]).unwrap()
}

async fn free_port() -> u16 {
    let l = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chain_hit_returns_chain_ip_and_ignores_upstream() {
    let dns_port = free_port().await;
    let up_port = free_port().await;
    let dns_addr: SocketAddr = format!("127.0.0.1:{dns_port}").parse().unwrap();
    let up_addr: SocketAddr = format!("127.0.0.1:{up_port}").parse().unwrap();

    tokio::spawn(run_fake_upstream(up_addr));

    let mut entries = std::collections::HashMap::new();
    entries.insert("r-ddns.local".to_string(), "10.0.0.42".to_string());
    let resolver = Arc::new(StubResolver { entries });

    let server = DnsServer::new(dns_addr, resolver).with_upstream(up_addr);
    tokio::spawn(server.run());
    tokio::time::sleep(Duration::from_millis(100)).await;

    let resp = query(dns_addr, "r-ddns.local.").await;
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    let ips: Vec<Ipv4Addr> = resp
        .answers()
        .iter()
        .filter_map(|r| match r.data() {
            Some(RData::A(A(a))) => Some(*a),
            _ => None,
        })
        .collect();
    assert_eq!(ips, vec![Ipv4Addr::new(10, 0, 0, 42)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_chain_query_is_forwarded_to_upstream() {
    let dns_port = free_port().await;
    let up_port = free_port().await;
    let dns_addr: SocketAddr = format!("127.0.0.1:{dns_port}").parse().unwrap();
    let up_addr: SocketAddr = format!("127.0.0.1:{up_port}").parse().unwrap();

    tokio::spawn(run_fake_upstream(up_addr));

    let resolver = Arc::new(StubResolver { entries: Default::default() });
    let server = DnsServer::new(dns_addr, resolver).with_upstream(up_addr);
    tokio::spawn(server.run());
    tokio::time::sleep(Duration::from_millis(100)).await;

    let resp = query(dns_addr, "example.com.").await;
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    let ips: Vec<Ipv4Addr> = resp
        .answers()
        .iter()
        .filter_map(|r| match r.data() {
            Some(RData::A(A(a))) => Some(*a),
            _ => None,
        })
        .collect();
    // The fake upstream always answers 9.9.9.9.
    assert_eq!(ips, vec![Ipv4Addr::new(9, 9, 9, 9)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_upstream_returns_nxdomain_not_servfail() {
    let dns_port = free_port().await;
    let dns_addr: SocketAddr = format!("127.0.0.1:{dns_port}").parse().unwrap();

    let resolver = Arc::new(StubResolver { entries: Default::default() });
    let server = DnsServer::new(dns_addr, resolver);
    tokio::spawn(server.run());
    tokio::time::sleep(Duration::from_millis(100)).await;

    let resp = query(dns_addr, "example.com.").await;
    assert_eq!(resp.response_code(), ResponseCode::NXDomain);
}
