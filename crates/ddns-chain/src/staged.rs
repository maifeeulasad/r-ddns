// Transactional overlay for applying a batch of txs atomically.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// The chain used to apply txs one-by-one directly to the backing state:
// if tx #k failed (or the post-apply state_root mismatched the proposer's
// claim), writes from txs 1..k-1 had already landed, and the node was
// permanently divergent from honest peers.
//
// `StagedState<B>` wraps a read-only base view and maintains an in-memory
// overlay of pending puts/deletes. It implements both `StateView` and
// `StateMut`, so `StateTransition` can drive it unchanged. Nothing hits
// the base until `commit_to(target)` is called — and that is only called
// after all txs in the block have successfully applied AND the staged
// `state_root()` matches what the proposer committed to.

use std::collections::BTreeMap;
use std::sync::Mutex;

use ddns_crypto::{sha256, Hash};

use crate::codec::{decode, encode};
use crate::error::ChainError;
use crate::registry::{RegistryId, RegistryRecord};
use crate::state::{
    all_dom_prefix, dom_key, dom_prefix_for, reg_key, reg_prefix, StateMut, StateView,
};

#[derive(Clone)]
enum Op<T> {
    Put(T),
    Delete,
}

#[derive(Default)]
struct Overlay {
    // Keyed on the same reg_key/dom_key byte layout that SledState and
    // MemState use, so a BTreeMap scan yields canonical order.
    registries: BTreeMap<Vec<u8>, Op<Vec<u8>>>, // Op<bincode(RegistryRecord)>
    domains: BTreeMap<Vec<u8>, Op<String>>,
}

pub struct StagedState<'a, B: StateView + ?Sized> {
    base: &'a B,
    overlay: Mutex<Overlay>,
}

impl<'a, B: StateView + ?Sized> StagedState<'a, B> {
    pub fn new(base: &'a B) -> Self {
        Self {
            base,
            overlay: Mutex::new(Overlay::default()),
        }
    }

    /// Flush every staged op to `target` in canonical order, then commit.
    /// Consumes `self` — a staged batch is single-use.
    pub fn commit_to<S: StateMut + ?Sized>(self, target: &S) -> Result<(), ChainError> {
        let o = self
            .overlay
            .into_inner()
            .map_err(|e| ChainError::State(e.to_string()))?;

        // Apply registry ops first so a Delete's cascade in the base has
        // the chance to fire before fresh domains land under a recreated id.
        for (_k, op) in o.registries {
            match op {
                Op::Put(bytes) => {
                    let rec: RegistryRecord = decode(&bytes)?;
                    target.put_registry(&rec)?;
                }
                Op::Delete => {
                    // The key's trailing bytes are the address; reconstruct id.
                    // We don't need it from the key: the overlay already recorded
                    // all cascaded domain Deletes, so a per-id cascade here would
                    // just repeat work. But delete_registry on the base will
                    // *also* cascade base-side domains that the overlay never
                    // learned about, which is what we want.
                    // Recover RegistryId from the stored key.
                    // reg_key layout: b"reg:" (4 bytes) + 20 address bytes.
                    // (Any shorter/longer key means the module invariants are
                    // broken — treat that as a bug, not data.)
                    debug_assert!(_k.len() == 4 + 20 && _k.starts_with(b"reg:"));
                    let mut addr = [0u8; 20];
                    addr.copy_from_slice(&_k[4..4 + 20]);
                    let id = RegistryId::new(ddns_crypto::Address(addr));
                    target.delete_registry(&id)?;
                }
            }
        }

        for (k, op) in o.domains {
            // dom_key: b"dom:" (4) + 20 address + b":" (1) + domain bytes.
            debug_assert!(k.len() > 4 + 20 && k.starts_with(b"dom:"));
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&k[4..4 + 20]);
            let id = RegistryId::new(ddns_crypto::Address(addr));
            let domain = std::str::from_utf8(&k[4 + 20 + 1..])
                .map_err(|e| ChainError::State(format!("domain utf8: {e}")))?;
            match op {
                Op::Put(ip) => target.put_domain(&id, domain, &ip)?,
                Op::Delete => target.delete_domain(&id, domain)?,
            }
        }

        target.commit()
    }

    /// Materialize the effective registry key stream (base merged with
    /// overlay) in canonical byte order.
    fn each_registry<F: FnMut(&[u8], &[u8])>(&self, mut f: F) -> Result<(), ChainError> {
        // Collect base bytes first.
        let mut base_bytes: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for r in self.base.list_registries()? {
            base_bytes.insert(reg_key(&r.id), encode(&r)?);
        }
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        for (k, op) in &o.registries {
            match op {
                Op::Put(b) => {
                    base_bytes.insert(k.clone(), b.clone());
                }
                Op::Delete => {
                    base_bytes.remove(k);
                }
            }
        }
        drop(o);
        for (k, v) in &base_bytes {
            f(k, v);
        }
        Ok(())
    }

    fn each_domain<F: FnMut(&[u8], &[u8])>(&self, mut f: F) -> Result<(), ChainError> {
        // Build a merged map keyed on dom_key for every registry.
        // For the base: iterate every base registry and pull its domains.
        //   (list_domains needs an id; overlay-only domains for a staged-
        //    created registry are already in the overlay.)
        let mut merged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        for r in self.base.list_registries()? {
            for (d, ip) in self.base.list_domains(&r.id)? {
                merged.insert(dom_key(&r.id, &d), Some(ip.into_bytes()));
            }
        }
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        for (k, op) in &o.domains {
            match op {
                Op::Put(ip) => {
                    merged.insert(k.clone(), Some(ip.as_bytes().to_vec()));
                }
                Op::Delete => {
                    merged.insert(k.clone(), None);
                }
            }
        }
        drop(o);
        for (k, v) in &merged {
            if let Some(b) = v {
                f(k, b);
            }
        }
        Ok(())
    }
}

impl<'a, B: StateView + ?Sized> StateView for StagedState<'a, B> {
    fn get_registry(&self, id: &RegistryId) -> Result<Option<RegistryRecord>, ChainError> {
        let k = reg_key(id);
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        if let Some(op) = o.registries.get(&k) {
            return match op {
                Op::Put(bytes) => Ok(Some(decode(bytes)?)),
                Op::Delete => Ok(None),
            };
        }
        drop(o);
        self.base.get_registry(id)
    }

    fn list_registries(&self) -> Result<Vec<RegistryRecord>, ChainError> {
        let mut out: BTreeMap<Vec<u8>, RegistryRecord> = BTreeMap::new();
        for r in self.base.list_registries()? {
            out.insert(reg_key(&r.id), r);
        }
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        for (k, op) in &o.registries {
            match op {
                Op::Put(bytes) => {
                    out.insert(k.clone(), decode(bytes)?);
                }
                Op::Delete => {
                    out.remove(k);
                }
            }
        }
        drop(o);
        Ok(out.into_values().collect())
    }

    fn get_domain(&self, id: &RegistryId, domain: &str) -> Result<Option<String>, ChainError> {
        let k = dom_key(id, domain);
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        if let Some(op) = o.domains.get(&k) {
            return match op {
                Op::Put(ip) => Ok(Some(ip.clone())),
                Op::Delete => Ok(None),
            };
        }
        drop(o);
        self.base.get_domain(id, domain)
    }

    fn list_domains(&self, id: &RegistryId) -> Result<Vec<(String, String)>, ChainError> {
        let prefix = dom_prefix_for(id);
        let mut map: BTreeMap<String, Option<String>> = BTreeMap::new();
        for (d, ip) in self.base.list_domains(id)? {
            map.insert(d, Some(ip));
        }
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        for (k, op) in o.domains.range(prefix.clone()..) {
            if !k.starts_with(&prefix) {
                break;
            }
            let domain = String::from_utf8_lossy(&k[prefix.len()..]).into_owned();
            match op {
                Op::Put(ip) => {
                    map.insert(domain, Some(ip.clone()));
                }
                Op::Delete => {
                    map.insert(domain, None);
                }
            }
        }
        drop(o);
        Ok(map
            .into_iter()
            .filter_map(|(d, v)| v.map(|ip| (d, ip)))
            .collect())
    }

    fn state_root(&self) -> Result<Hash, ChainError> {
        let mut buf = Vec::with_capacity(4096);
        self.each_registry(|k, v| {
            buf.extend_from_slice(k);
            buf.extend_from_slice(v);
        })?;
        self.each_domain(|k, v| {
            buf.extend_from_slice(k);
            buf.extend_from_slice(v);
        })?;
        Ok(sha256(&buf))
    }
}

impl<'a, B: StateView + ?Sized> StateMut for StagedState<'a, B> {
    fn put_registry(&self, record: &RegistryRecord) -> Result<(), ChainError> {
        let mut o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        o.registries
            .insert(reg_key(&record.id), Op::Put(encode(record)?));
        Ok(())
    }

    fn delete_registry(&self, id: &RegistryId) -> Result<(), ChainError> {
        // Enumerate every domain currently visible under this registry
        // (base + overlay) and mark each as Delete, so the staged view
        // reflects the cascade even before commit_to fires.
        let visible = self.list_domains(id)?;
        let mut o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        o.registries.insert(reg_key(id), Op::Delete);
        for (domain, _ip) in visible {
            o.domains.insert(dom_key(id, &domain), Op::Delete);
        }
        Ok(())
    }

    fn put_domain(&self, id: &RegistryId, domain: &str, ip: &str) -> Result<(), ChainError> {
        let mut o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        o.domains
            .insert(dom_key(id, domain), Op::Put(ip.to_string()));
        Ok(())
    }

    fn delete_domain(&self, id: &RegistryId, domain: &str) -> Result<(), ChainError> {
        let mut o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        o.domains.insert(dom_key(id, domain), Op::Delete);
        Ok(())
    }

    fn commit(&self) -> Result<(), ChainError> {
        // commit on the staged view is a no-op; the real commit happens
        // in commit_to, which is the single door to the base.
        Ok(())
    }
}

// Silence unused-import warnings on the lightly-used helpers in some
// build configurations.
#[allow(dead_code)]
fn _touch() {
    let _ = reg_prefix();
    let _ = all_dom_prefix();
}
