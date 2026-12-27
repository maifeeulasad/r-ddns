// Domain resolver: chain-state → IP.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use std::sync::Arc;

use ddns_chain::{SledState, StateView};
use ddns_consensus::{Blockchain, PoaEngine};

/// Interface: look up a domain's IP.
pub trait DomainResolver: Send + Sync {
    /// Return the first matching IP across all known registries, or None.
    fn resolve(&self, domain: &str) -> Option<String>;

    /// Return every IP registered for `domain` across all registries,
    /// mirroring the prior work's `getAllResolvedAddresses`.
    fn resolve_all(&self, domain: &str) -> Vec<String>;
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
        // Reverse index: one prefix scan, independent of registry count.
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
}
