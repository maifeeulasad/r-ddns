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
        let registries = self.chain.state.list_registries().ok()?;
        for r in registries {
            if let Ok(Some(ip)) = self.chain.state.get_domain(&r.id, domain) {
                return Some(ip);
            }
        }
        None
    }

    fn resolve_all(&self, domain: &str) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(registries) = self.chain.state.list_registries() else {
            return out;
        };
        for r in registries {
            if let Ok(Some(ip)) = self.chain.state.get_domain(&r.id, domain) {
                out.push(ip);
            }
        }
        out
    }
}
