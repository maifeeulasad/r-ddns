// State abstraction + in-memory and sled implementations.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// OOP: `StateView` is the read interface, `StateMut` the write interface.
// Chain code depends on the traits so the backing store can be swapped
// (sled on disk, in-memory for tests, future alternatives) without
// touching the state-transition logic.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, RwLock};

use ddns_crypto::{sha256, Address, Hash, PublicKey};

use crate::codec::{decode, encode};
use crate::error::ChainError;
use crate::registry::{RegistryId, RegistryRecord};

/// Read-only view of chain state.
pub trait StateView: Send + Sync {
    fn get_registry(&self, id: &RegistryId) -> Result<Option<RegistryRecord>, ChainError>;
    fn list_registries(&self) -> Result<Vec<RegistryRecord>, ChainError>;
    fn get_domain(&self, id: &RegistryId, domain: &str) -> Result<Option<String>, ChainError>;
    fn list_domains(&self, id: &RegistryId) -> Result<Vec<(String, String)>, ChainError>;

    /// Current expected tx nonce for `addr`. Fresh accounts return 0.
    fn get_nonce(&self, addr: &Address) -> Result<u64, ChainError>;

    /// Enumerate every stored (non_key bytes, nonce) pair, in canonical
    /// byte-sorted order. Needed by the staged overlay to compose a
    /// matching state_root. Addresses whose nonce is still 0 (and thus
    /// never written) are not included.
    fn list_all_nonces(&self) -> Result<Vec<(Vec<u8>, u64)>, ChainError>;

    /// True iff `addr` is currently an admin.
    fn is_admin(&self, addr: &Address) -> Result<bool, ChainError>;

    /// Every (address, public key) pair currently in the admin set.
    /// Canonical byte-sorted order.
    fn list_admins(&self) -> Result<Vec<(Address, PublicKey)>, ChainError>;

    /// All (registry_id, ip) pairs for `domain` across every registry.
    /// Default impl walks every registry (O(R)); concrete backends
    /// override with a prefix scan on the reverse index (O(k) where k
    /// is the number of registrations of this name).
    fn resolve_domain_everywhere(
        &self,
        domain: &str,
    ) -> Result<Vec<(RegistryId, String)>, ChainError> {
        let mut out = Vec::new();
        for r in self.list_registries()? {
            if let Some(ip) = self.get_domain(&r.id, domain)? {
                out.push((r.id, ip));
            }
        }
        Ok(out)
    }

    /// Deterministic 32-byte commitment to the entire state.
    /// Implementations hash a canonical byte stream of
    /// (registries + domains + nonces + admins) in sorted order.
    fn state_root(&self) -> Result<Hash, ChainError>;
}

/// Writable state.
pub trait StateMut: StateView {
    fn put_registry(&self, record: &RegistryRecord) -> Result<(), ChainError>;
    fn delete_registry(&self, id: &RegistryId) -> Result<(), ChainError>;
    fn put_domain(&self, id: &RegistryId, domain: &str, ip: &str) -> Result<(), ChainError>;
    fn delete_domain(&self, id: &RegistryId, domain: &str) -> Result<(), ChainError>;
    fn set_nonce(&self, addr: &Address, n: u64) -> Result<(), ChainError>;
    fn put_admin(&self, pk: &PublicKey) -> Result<(), ChainError>;
    fn delete_admin(&self, addr: &Address) -> Result<(), ChainError>;

    /// Flush any pending writes to durable storage. In-memory impls may noop.
    fn commit(&self) -> Result<(), ChainError>;
}

// ---------- key helpers (shared) ---------------------------------------------
//
// These are pub(crate) so the staged-state overlay can produce the same
// canonical byte stream that MemState and SledState use for state_root.

pub(crate) fn reg_key(id: &RegistryId) -> Vec<u8> {
    let mut k = b"reg:".to_vec();
    k.extend_from_slice(id.as_address().0.as_ref());
    k
}

pub(crate) fn reg_prefix() -> &'static [u8] {
    b"reg:"
}

pub(crate) fn dom_key(id: &RegistryId, domain: &str) -> Vec<u8> {
    let mut k = b"dom:".to_vec();
    k.extend_from_slice(id.as_address().0.as_ref());
    k.push(b':');
    k.extend_from_slice(domain.as_bytes());
    k
}

pub(crate) fn dom_prefix_for(id: &RegistryId) -> Vec<u8> {
    let mut k = b"dom:".to_vec();
    k.extend_from_slice(id.as_address().0.as_ref());
    k.push(b':');
    k
}

pub(crate) fn all_dom_prefix() -> &'static [u8] {
    b"dom:"
}

pub(crate) fn non_key(addr: &Address) -> Vec<u8> {
    let mut k = b"non:".to_vec();
    k.extend_from_slice(addr.0.as_ref());
    k
}

pub(crate) fn non_prefix() -> &'static [u8] {
    b"non:"
}

pub(crate) fn adm_key(addr: &Address) -> Vec<u8> {
    let mut k = b"adm:".to_vec();
    k.extend_from_slice(addr.0.as_ref());
    k
}

pub(crate) fn adm_prefix() -> &'static [u8] {
    b"adm:"
}

/// Reverse index key: idx:<domain>\0<20-byte-addr> → ip bytes.
/// The NUL byte between domain and address acts as a stable separator
/// (domains can't contain NUL under the chain's own validator), so a
/// prefix scan on `idx:<domain>\0` yields exactly the registries that
/// have registered that name — in address-sorted order.
pub(crate) fn idx_key(domain: &str, addr: &Address) -> Vec<u8> {
    let mut k = b"idx:".to_vec();
    k.extend_from_slice(domain.as_bytes());
    k.push(0u8);
    k.extend_from_slice(addr.0.as_ref());
    k
}

pub(crate) fn idx_prefix_for(domain: &str) -> Vec<u8> {
    let mut k = b"idx:".to_vec();
    k.extend_from_slice(domain.as_bytes());
    k.push(0u8);
    k
}

// ============================================================================
// In-memory implementation (for tests and lightweight nodes).
// ============================================================================

#[derive(Default)]
struct MemInner {
    registries: BTreeMap<Vec<u8>, Vec<u8>>, // reg_key -> bincode(RegistryRecord)
    domains: BTreeMap<Vec<u8>, String>,     // dom_key -> ip
    nonces: BTreeMap<Vec<u8>, u64>,         // non_key -> next expected nonce
    admins: BTreeMap<Vec<u8>, Vec<u8>>,     // adm_key -> bincode(PublicKey)
    idx: BTreeMap<Vec<u8>, String>,         // idx:<domain>\0<addr> -> ip
}

pub struct MemState {
    inner: RwLock<MemInner>,
}

impl MemState {
    pub fn new() -> Self {
        MemState {
            inner: RwLock::new(MemInner::default()),
        }
    }
}

impl Default for MemState {
    fn default() -> Self {
        Self::new()
    }
}

impl StateView for MemState {
    fn get_registry(&self, id: &RegistryId) -> Result<Option<RegistryRecord>, ChainError> {
        let g = self.inner.read().map_err(|e| ChainError::State(e.to_string()))?;
        match g.registries.get(&reg_key(id)) {
            Some(bytes) => Ok(Some(decode(bytes)?)),
            None => Ok(None),
        }
    }

    fn list_registries(&self) -> Result<Vec<RegistryRecord>, ChainError> {
        let g = self.inner.read().map_err(|e| ChainError::State(e.to_string()))?;
        g.registries
            .values()
            .map(|v| decode::<RegistryRecord>(v))
            .collect()
    }

    fn get_domain(&self, id: &RegistryId, domain: &str) -> Result<Option<String>, ChainError> {
        let g = self.inner.read().map_err(|e| ChainError::State(e.to_string()))?;
        Ok(g.domains.get(&dom_key(id, domain)).cloned())
    }

    fn list_domains(&self, id: &RegistryId) -> Result<Vec<(String, String)>, ChainError> {
        let g = self.inner.read().map_err(|e| ChainError::State(e.to_string()))?;
        let prefix = dom_prefix_for(id);
        let out: Vec<(String, String)> = g
            .domains
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(k, v)| {
                let domain = String::from_utf8_lossy(&k[prefix.len()..]).into_owned();
                (domain, v.clone())
            })
            .collect();
        Ok(out)
    }

    fn get_nonce(&self, addr: &Address) -> Result<u64, ChainError> {
        let g = self.inner.read().map_err(|e| ChainError::State(e.to_string()))?;
        Ok(g.nonces.get(&non_key(addr)).copied().unwrap_or(0))
    }

    fn list_all_nonces(&self) -> Result<Vec<(Vec<u8>, u64)>, ChainError> {
        let g = self.inner.read().map_err(|e| ChainError::State(e.to_string()))?;
        Ok(g.nonces.iter().map(|(k, v)| (k.clone(), *v)).collect())
    }

    fn is_admin(&self, addr: &Address) -> Result<bool, ChainError> {
        let g = self.inner.read().map_err(|e| ChainError::State(e.to_string()))?;
        Ok(g.admins.contains_key(&adm_key(addr)))
    }

    fn list_admins(&self) -> Result<Vec<(Address, PublicKey)>, ChainError> {
        let g = self.inner.read().map_err(|e| ChainError::State(e.to_string()))?;
        let mut out = Vec::with_capacity(g.admins.len());
        for (k, v) in g.admins.iter() {
            let mut addr_bytes = [0u8; 20];
            addr_bytes.copy_from_slice(&k[4..4 + 20]);
            let pk: PublicKey = decode(v)?;
            out.push((Address(addr_bytes), pk));
        }
        Ok(out)
    }

    fn resolve_domain_everywhere(
        &self,
        domain: &str,
    ) -> Result<Vec<(RegistryId, String)>, ChainError> {
        let g = self.inner.read().map_err(|e| ChainError::State(e.to_string()))?;
        let prefix = idx_prefix_for(domain);
        let mut out = Vec::new();
        for (k, ip) in g.idx.range(prefix.clone()..) {
            if !k.starts_with(&prefix) {
                break;
            }
            let mut addr_bytes = [0u8; 20];
            addr_bytes.copy_from_slice(&k[prefix.len()..prefix.len() + 20]);
            out.push((RegistryId::new(Address(addr_bytes)), ip.clone()));
        }
        Ok(out)
    }

    fn state_root(&self) -> Result<Hash, ChainError> {
        let g = self.inner.read().map_err(|e| ChainError::State(e.to_string()))?;
        let mut buf = Vec::with_capacity(4096);
        // BTreeMap iterates in key order → deterministic.
        for (k, v) in g.registries.iter() {
            buf.extend_from_slice(k);
            buf.extend_from_slice(v);
        }
        for (k, v) in g.domains.iter() {
            buf.extend_from_slice(k);
            buf.extend_from_slice(v.as_bytes());
        }
        for (k, v) in g.nonces.iter() {
            buf.extend_from_slice(k);
            buf.extend_from_slice(&v.to_be_bytes());
        }
        for (k, v) in g.admins.iter() {
            buf.extend_from_slice(k);
            buf.extend_from_slice(v);
        }
        Ok(sha256(&buf))
    }
}

impl StateMut for MemState {
    fn put_registry(&self, record: &RegistryRecord) -> Result<(), ChainError> {
        let mut g = self.inner.write().map_err(|e| ChainError::State(e.to_string()))?;
        g.registries.insert(reg_key(&record.id), encode(record)?);
        Ok(())
    }

    fn delete_registry(&self, id: &RegistryId) -> Result<(), ChainError> {
        let mut g = self.inner.write().map_err(|e| ChainError::State(e.to_string()))?;
        g.registries.remove(&reg_key(id));
        // Cascade: remove all domains in this registry AND their index
        // entries.
        let prefix = dom_prefix_for(id);
        let drop_keys: Vec<(Vec<u8>, String)> = g
            .domains
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _v)| {
                let domain = String::from_utf8_lossy(&k[prefix.len()..]).into_owned();
                (k.clone(), domain)
            })
            .collect();
        for (dk, domain) in drop_keys {
            g.domains.remove(&dk);
            g.idx.remove(&idx_key(&domain, id.as_address()));
        }
        Ok(())
    }

    fn put_domain(&self, id: &RegistryId, domain: &str, ip: &str) -> Result<(), ChainError> {
        let mut g = self.inner.write().map_err(|e| ChainError::State(e.to_string()))?;
        g.domains.insert(dom_key(id, domain), ip.to_string());
        g.idx
            .insert(idx_key(domain, id.as_address()), ip.to_string());
        Ok(())
    }

    fn delete_domain(&self, id: &RegistryId, domain: &str) -> Result<(), ChainError> {
        let mut g = self.inner.write().map_err(|e| ChainError::State(e.to_string()))?;
        g.domains.remove(&dom_key(id, domain));
        g.idx.remove(&idx_key(domain, id.as_address()));
        Ok(())
    }

    fn set_nonce(&self, addr: &Address, n: u64) -> Result<(), ChainError> {
        let mut g = self.inner.write().map_err(|e| ChainError::State(e.to_string()))?;
        g.nonces.insert(non_key(addr), n);
        Ok(())
    }

    fn put_admin(&self, pk: &PublicKey) -> Result<(), ChainError> {
        let addr = Address::from_public_key(pk);
        let mut g = self.inner.write().map_err(|e| ChainError::State(e.to_string()))?;
        g.admins.insert(adm_key(&addr), encode(pk)?);
        Ok(())
    }

    fn delete_admin(&self, addr: &Address) -> Result<(), ChainError> {
        let mut g = self.inner.write().map_err(|e| ChainError::State(e.to_string()))?;
        g.admins.remove(&adm_key(addr));
        Ok(())
    }

    fn commit(&self) -> Result<(), ChainError> {
        Ok(())
    }
}

// ============================================================================
// Sled-backed implementation.
// ============================================================================

pub struct SledState {
    db: sled::Db,
    // Guards writes so state_root ordering stays stable under concurrent ops.
    write_lock: Mutex<()>,
}

impl SledState {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, ChainError> {
        let db = sled::open(path).map_err(|e| ChainError::State(e.to_string()))?;
        Ok(SledState {
            db,
            write_lock: Mutex::new(()),
        })
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, sled::IVec)>, ChainError> {
        let mut out = Vec::new();
        for item in self.db.scan_prefix(prefix) {
            let (k, v) = item.map_err(|e| ChainError::State(e.to_string()))?;
            out.push((k.to_vec(), v));
        }
        Ok(out)
    }
}

impl StateView for SledState {
    fn get_registry(&self, id: &RegistryId) -> Result<Option<RegistryRecord>, ChainError> {
        match self
            .db
            .get(reg_key(id))
            .map_err(|e| ChainError::State(e.to_string()))?
        {
            Some(v) => Ok(Some(decode(&v)?)),
            None => Ok(None),
        }
    }

    fn list_registries(&self) -> Result<Vec<RegistryRecord>, ChainError> {
        self.scan_prefix(reg_prefix())?
            .into_iter()
            .map(|(_, v)| decode::<RegistryRecord>(&v))
            .collect()
    }

    fn get_domain(&self, id: &RegistryId, domain: &str) -> Result<Option<String>, ChainError> {
        match self
            .db
            .get(dom_key(id, domain))
            .map_err(|e| ChainError::State(e.to_string()))?
        {
            Some(v) => Ok(Some(
                String::from_utf8(v.to_vec()).map_err(|e| ChainError::State(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    fn list_domains(&self, id: &RegistryId) -> Result<Vec<(String, String)>, ChainError> {
        let prefix = dom_prefix_for(id);
        let mut out = Vec::new();
        for (k, v) in self.scan_prefix(&prefix)? {
            let domain = String::from_utf8_lossy(&k[prefix.len()..]).into_owned();
            let ip =
                String::from_utf8(v.to_vec()).map_err(|e| ChainError::State(e.to_string()))?;
            out.push((domain, ip));
        }
        Ok(out)
    }

    fn get_nonce(&self, addr: &Address) -> Result<u64, ChainError> {
        match self
            .db
            .get(non_key(addr))
            .map_err(|e| ChainError::State(e.to_string()))?
        {
            Some(v) => {
                let bytes: [u8; 8] = v
                    .as_ref()
                    .try_into()
                    .map_err(|_| ChainError::State("nonce value must be 8 bytes".into()))?;
                Ok(u64::from_be_bytes(bytes))
            }
            None => Ok(0),
        }
    }

    fn list_all_nonces(&self) -> Result<Vec<(Vec<u8>, u64)>, ChainError> {
        let mut out = Vec::new();
        for (k, v) in self.scan_prefix(non_prefix())? {
            let bytes: [u8; 8] = v
                .as_ref()
                .try_into()
                .map_err(|_| ChainError::State("nonce value must be 8 bytes".into()))?;
            out.push((k, u64::from_be_bytes(bytes)));
        }
        Ok(out)
    }

    fn is_admin(&self, addr: &Address) -> Result<bool, ChainError> {
        self.db
            .contains_key(adm_key(addr))
            .map_err(|e| ChainError::State(e.to_string()))
    }

    fn list_admins(&self) -> Result<Vec<(Address, PublicKey)>, ChainError> {
        let mut out = Vec::new();
        for (k, v) in self.scan_prefix(adm_prefix())? {
            let mut addr_bytes = [0u8; 20];
            addr_bytes.copy_from_slice(&k[4..4 + 20]);
            let pk: PublicKey = decode(&v)?;
            out.push((Address(addr_bytes), pk));
        }
        Ok(out)
    }

    fn resolve_domain_everywhere(
        &self,
        domain: &str,
    ) -> Result<Vec<(RegistryId, String)>, ChainError> {
        let prefix = idx_prefix_for(domain);
        let mut out = Vec::new();
        for (k, v) in self.scan_prefix(&prefix)? {
            let mut addr_bytes = [0u8; 20];
            addr_bytes.copy_from_slice(&k[prefix.len()..prefix.len() + 20]);
            let ip = String::from_utf8(v.to_vec())
                .map_err(|e| ChainError::State(e.to_string()))?;
            out.push((RegistryId::new(Address(addr_bytes)), ip));
        }
        Ok(out)
    }

    fn state_root(&self) -> Result<Hash, ChainError> {
        let mut buf = Vec::with_capacity(4096);
        for (k, v) in self.scan_prefix(reg_prefix())? {
            buf.extend_from_slice(&k);
            buf.extend_from_slice(&v);
        }
        for (k, v) in self.scan_prefix(all_dom_prefix())? {
            buf.extend_from_slice(&k);
            buf.extend_from_slice(&v);
        }
        for (k, v) in self.scan_prefix(non_prefix())? {
            buf.extend_from_slice(&k);
            buf.extend_from_slice(&v);
        }
        for (k, v) in self.scan_prefix(adm_prefix())? {
            buf.extend_from_slice(&k);
            buf.extend_from_slice(&v);
        }
        Ok(sha256(&buf))
    }
}

impl StateMut for SledState {
    fn put_registry(&self, record: &RegistryRecord) -> Result<(), ChainError> {
        let _g = self.write_lock.lock().map_err(|e| ChainError::State(e.to_string()))?;
        self.db
            .insert(reg_key(&record.id), encode(record)?)
            .map_err(|e| ChainError::State(e.to_string()))?;
        Ok(())
    }

    fn delete_registry(&self, id: &RegistryId) -> Result<(), ChainError> {
        let prefix = dom_prefix_for(id);
        let entries = self.scan_prefix(&prefix)?;
        let _g = self.write_lock.lock().map_err(|e| ChainError::State(e.to_string()))?;
        self.db
            .remove(reg_key(id))
            .map_err(|e| ChainError::State(e.to_string()))?;
        for (k, _) in entries {
            let domain = std::str::from_utf8(&k[prefix.len()..])
                .map_err(|e| ChainError::State(format!("domain utf8: {e}")))?;
            self.db
                .remove(&k)
                .map_err(|e| ChainError::State(e.to_string()))?;
            self.db
                .remove(idx_key(domain, id.as_address()))
                .map_err(|e| ChainError::State(e.to_string()))?;
        }
        Ok(())
    }

    fn put_domain(&self, id: &RegistryId, domain: &str, ip: &str) -> Result<(), ChainError> {
        let _g = self.write_lock.lock().map_err(|e| ChainError::State(e.to_string()))?;
        self.db
            .insert(dom_key(id, domain), ip.as_bytes())
            .map_err(|e| ChainError::State(e.to_string()))?;
        self.db
            .insert(idx_key(domain, id.as_address()), ip.as_bytes())
            .map_err(|e| ChainError::State(e.to_string()))?;
        Ok(())
    }

    fn delete_domain(&self, id: &RegistryId, domain: &str) -> Result<(), ChainError> {
        let _g = self.write_lock.lock().map_err(|e| ChainError::State(e.to_string()))?;
        self.db
            .remove(dom_key(id, domain))
            .map_err(|e| ChainError::State(e.to_string()))?;
        self.db
            .remove(idx_key(domain, id.as_address()))
            .map_err(|e| ChainError::State(e.to_string()))?;
        Ok(())
    }

    fn set_nonce(&self, addr: &Address, n: u64) -> Result<(), ChainError> {
        let _g = self.write_lock.lock().map_err(|e| ChainError::State(e.to_string()))?;
        self.db
            .insert(non_key(addr), &n.to_be_bytes())
            .map_err(|e| ChainError::State(e.to_string()))?;
        Ok(())
    }

    fn put_admin(&self, pk: &PublicKey) -> Result<(), ChainError> {
        let addr = Address::from_public_key(pk);
        let _g = self.write_lock.lock().map_err(|e| ChainError::State(e.to_string()))?;
        self.db
            .insert(adm_key(&addr), encode(pk)?)
            .map_err(|e| ChainError::State(e.to_string()))?;
        Ok(())
    }

    fn delete_admin(&self, addr: &Address) -> Result<(), ChainError> {
        let _g = self.write_lock.lock().map_err(|e| ChainError::State(e.to_string()))?;
        self.db
            .remove(adm_key(addr))
            .map_err(|e| ChainError::State(e.to_string()))?;
        Ok(())
    }

    fn commit(&self) -> Result<(), ChainError> {
        self.db.flush().map_err(|e| ChainError::State(e.to_string()))?;
        Ok(())
    }
}
