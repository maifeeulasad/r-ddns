// Domain resolver: chain-state → IP / typed records.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use std::sync::Arc;

use ddns_chain::{DnsRecord, RecordKind, SledState, StateView};
use ddns_consensus::{Blockchain, PoaEngine};

/// Interface: look up a domain's records.
pub trait DomainResolver: Send + Sync {
    /// Return the first matching A record IP across registries, or None.
    /// Convenience shortcut around `resolve_records(name, RecordKind::A)`.
    fn resolve(&self, domain: &str) -> Option<String>;

    /// Return every A record IP registered for `domain` across all
    /// registries, mirroring the prior work's `getAllResolvedAddresses`.
    fn resolve_all(&self, domain: &str) -> Vec<String>;

    /// Return every record of the given kind across all registries.
    /// Used by the DNS server to answer AAAA/CNAME/TXT queries.
    fn resolve_records(&self, name: &str, kind: RecordKind) -> Vec<DnsRecord>;
}

/// Resolver backed by live chain state.
pub struct ChainResolver {
    chain: Arc<Blockchain<SledState, PoaEngine>>,
}

impl ChainResolver {
    pub fn new(chain: Arc<Blockchain<SledState, PoaEngine>>) -> Self {
        ChainResolver { chain }
    }
}

impl DomainResolver for ChainResolver {
    fn resolve(&self, domain: &str) -> Option<String> {
        let hits = self.chain.state.resolve_domain_everywhere(domain).ok()?;
        hits.into_iter().next().map(|(_, ip)| ip)
    }

    fn resolve_all(&self, domain: &str) -> Vec<String> {
        self.chain
            .state
            .resolve_domain_everywhere(domain)
            .map(|v| v.into_iter().map(|(_, ip)| ip).collect())
            .unwrap_or_default()
    }

    fn resolve_records(&self, name: &str, kind: RecordKind) -> Vec<DnsRecord> {
        self.chain
            .state
            .resolve_records_everywhere(name, kind)
            .map(|v| v.into_iter().map(|(_, r)| r).collect())
            .unwrap_or_default()
    }
}
