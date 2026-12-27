// Integration test for the DNS server: chain-hit + upstream fallback.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use tokio::net::UdpSocket;

use ddns_chain::{DnsRecord, RecordKind};
use ddns_resolver::{DnsServer, DomainResolver};

/// Hand-rolled stub resolver with a static (name, kind) → Vec<record> map.
struct StubResolver {
    entries: std::collections::HashMap<String, String>,
    typed: std::collections::HashMap<(String, RecordKind), Vec<DnsRecord>>,
}

impl StubResolver {
    fn new_a_only(entries: std::collections::HashMap<String, String>) -> Self {
        StubResolver {
            entries,
            typed: Default::default(),
        }
    }

    fn push(&mut self, name: &str, record: DnsRecord) {
        self.typed
            .entry((name.to_string(), record.kind()))
            .or_default()
            .push(record);
    }
}

impl DomainResolver for StubResolver {
    fn resolve(&self, domain: &str) -> Option<String> {
        self.entries.get(domain).cloned()
    }
    fn resolve_all(&self, domain: &str) -> Vec<String> {
        self.resolve(domain).into_iter().collect()
    }
    fn resolve_records(&self, name: &str, kind: RecordKind) -> Vec<DnsRecord> {
        if kind == RecordKind::A {
            return self
                .resolve_all(name)
                .into_iter()
                .map(DnsRecord::A)
                .collect();
        }
        self.typed
            .get(&(name.to_string(), kind))
            .cloned()
            .unwrap_or_default()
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
    query_type(server, name, RecordType::A).await
}

async fn query_type(server: SocketAddr, name: &str, ty: RecordType) -> Message {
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
    q.set_query_type(ty);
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
    let resolver = Arc::new(StubResolver::new_a_only(entries));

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

    let resolver = Arc::new(StubResolver::new_a_only(Default::default()));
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

    let resolver = Arc::new(StubResolver::new_a_only(Default::default()));
    let server = DnsServer::new(dns_addr, resolver);
    tokio::spawn(server.run());
    tokio::time::sleep(Duration::from_millis(100)).await;

    let resp = query(dns_addr, "example.com.").await;
    assert_eq!(resp.response_code(), ResponseCode::NXDomain);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_four_record_types_are_served() {
    let dns_port = free_port().await;
    let dns_addr: SocketAddr = format!("127.0.0.1:{dns_port}").parse().unwrap();

    let mut entries = std::collections::HashMap::new();
    entries.insert("multi.example".to_string(), "10.0.0.7".to_string());
    let mut resolver = StubResolver::new_a_only(entries);
    resolver.push("multi.example", DnsRecord::Aaaa("2001:db8::7".into()));
    resolver.push(
        "www.multi.example",
        DnsRecord::Cname("multi.example".into()),
    );
    resolver.push("multi.example", DnsRecord::Txt("v=r-ddns1 hello".into()));
    let resolver = Arc::new(resolver);

    let server = DnsServer::new(dns_addr, resolver);
    tokio::spawn(server.run());
    tokio::time::sleep(Duration::from_millis(100)).await;

    // A
    let resp = query_type(dns_addr, "multi.example.", RecordType::A).await;
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    let ips: Vec<_> = resp
        .answers()
        .iter()
        .filter_map(|r| match r.data() {
            Some(RData::A(A(a))) => Some(*a),
            _ => None,
        })
        .collect();
    assert_eq!(ips, vec![Ipv4Addr::new(10, 0, 0, 7)]);

    // AAAA
    let resp = query_type(dns_addr, "multi.example.", RecordType::AAAA).await;
    let v6: Vec<_> = resp
        .answers()
        .iter()
        .filter_map(|r| match r.data() {
            Some(RData::AAAA(AAAA(a))) => Some(a.to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(v6, vec!["2001:db8::7"]);

    // CNAME
    let resp = query_type(dns_addr, "www.multi.example.", RecordType::CNAME).await;
    let cnames: Vec<_> = resp
        .answers()
        .iter()
        .filter_map(|r| match r.data() {
            Some(RData::CNAME(CNAME(n))) => Some(n.to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(cnames, vec!["multi.example.".to_string()]);

    // TXT
    let resp = query_type(dns_addr, "multi.example.", RecordType::TXT).await;
    let txts: Vec<_> = resp
        .answers()
        .iter()
        .filter_map(|r| match r.data() {
            Some(RData::TXT(t)) => Some(
                t.txt_data()
                    .iter()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .collect::<Vec<_>>()
                    .join(""),
            ),
            _ => None,
        })
        .collect();
    assert_eq!(txts, vec!["v=r-ddns1 hello".to_string()]);
}
