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

use ddns_crypto::{sha256, Address, Hash, PublicKey};

use crate::codec::{decode, encode};
use crate::error::ChainError;
use crate::record::{DnsRecord, RecordKind};
use crate::registry::{RegistryId, RegistryRecord};
use crate::state::{
    adm_key, all_dom_prefix, dom_key, dom_prefix_for, non_key, rec_key, rec_prefix_for_reg,
    reg_key, StateMut, StateView,
};

#[derive(Clone)]
enum Op<T> {
    Put(T),
    Delete,
}

#[derive(Default)]
struct Overlay {
    // Keyed on the same reg_key/dom_key/non_key/adm_key/rec_key/ridx_key
    // byte layout that SledState and MemState use, so a BTreeMap scan
    // yields canonical order.
    registries: BTreeMap<Vec<u8>, Op<Vec<u8>>>, // Op<bincode(RegistryRecord)>
    domains: BTreeMap<Vec<u8>, Op<String>>,
    nonces: BTreeMap<Vec<u8>, u64>, // puts only; nonces are never deleted
    admins: BTreeMap<Vec<u8>, Op<Vec<u8>>>, // Op<bincode(PublicKey)>
    records: BTreeMap<Vec<u8>, Op<Vec<u8>>>, // Op<bincode(DnsRecord)>, non-A only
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

        for (k, n) in o.nonces {
            debug_assert!(k.len() == 4 + 20 && k.starts_with(b"non:"));
            let mut addr_bytes = [0u8; 20];
            addr_bytes.copy_from_slice(&k[4..4 + 20]);
            target.set_nonce(&ddns_crypto::Address(addr_bytes), n)?;
        }

        for (k, op) in o.admins {
            debug_assert!(k.len() == 4 + 20 && k.starts_with(b"adm:"));
            let mut addr_bytes = [0u8; 20];
            addr_bytes.copy_from_slice(&k[4..4 + 20]);
            let addr = ddns_crypto::Address(addr_bytes);
            match op {
                Op::Put(bytes) => {
                    let pk: PublicKey = decode(&bytes)?;
                    target.put_admin(&pk)?;
                }
                Op::Delete => target.delete_admin(&addr)?,
            }
        }

        for (k, op) in o.records {
            // rec_key: "rec:" (4) + 20 addr + 1 kind + name
            debug_assert!(k.len() > 4 + 20 + 1 && k.starts_with(b"rec:"));
            let mut addr_bytes = [0u8; 20];
            addr_bytes.copy_from_slice(&k[4..4 + 20]);
            let id = RegistryId::new(Address(addr_bytes));
            let kind = RecordKind::from_u8(k[4 + 20])
                .ok_or_else(|| ChainError::State(format!("bad kind byte {}", k[4 + 20])))?;
            let name = std::str::from_utf8(&k[4 + 20 + 1..])
                .map_err(|e| ChainError::State(format!("record name utf8: {e}")))?;
            match op {
                Op::Put(bytes) => {
                    let rec: DnsRecord = decode(&bytes)?;
                    target.put_record_raw(&id, name, &rec)?;
                }
                Op::Delete => target.delete_record_raw(&id, name, kind)?,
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

    fn each_admin<F: FnMut(&[u8], &[u8])>(&self, mut f: F) -> Result<(), ChainError> {
        let mut merged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        for (addr, pk) in self.base.list_admins()? {
            merged.insert(adm_key(&addr), Some(encode(&pk)?));
        }
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        for (k, op) in &o.admins {
            match op {
                Op::Put(bytes) => {
                    merged.insert(k.clone(), Some(bytes.clone()));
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

    fn each_record<F: FnMut(&[u8], &[u8])>(&self, mut f: F) -> Result<(), ChainError> {
        // Union: non-A records from every base registry, merged with
        // overlay edits.
        let mut merged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        for r in self.base.list_registries()? {
            for (name, rec) in self.base.list_records_non_a(&r.id)? {
                merged.insert(rec_key(&r.id, rec.kind(), &name), Some(encode(&rec)?));
            }
        }
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        for (k, op) in &o.records {
            match op {
                Op::Put(bytes) => {
                    merged.insert(k.clone(), Some(bytes.clone()));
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

    fn each_nonce<F: FnMut(&[u8], u64)>(&self, mut f: F) -> Result<(), ChainError> {
        // Materialize base nonces first. Base implementations don't expose
        // an "iterate all nonces" method on StateView, so we rely on the
        // fact that every address with a non-zero nonce must have been
        // written here or by the overlay in a prior block. Walk the
        // overlay touches first; their base values we re-read via
        // get_nonce to keep identical ordering.
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        // For keys the overlay touches, the overlay value is final.
        let mut merged: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        for (k, n) in &o.nonces {
            merged.insert(k.clone(), *n);
        }
        drop(o);
        // Union with base: every signer that has ever acted will have
        // state_root roll in the base's non: entries via the SledState /
        // MemState state_root — so it's enough that each concrete base
        // includes them in its own state_root. Here we need the SAME
        // byte stream as the post-commit base. Pull in base entries from
        // list_all_nonces (added below).
        for (k, n) in self.base.list_all_nonces()? {
            merged.entry(k).or_insert(n);
        }
        for (k, n) in &merged {
            f(k, *n);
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

    fn get_nonce(&self, addr: &Address) -> Result<u64, ChainError> {
        let k = non_key(addr);
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        if let Some(n) = o.nonces.get(&k) {
            return Ok(*n);
        }
        drop(o);
        self.base.get_nonce(addr)
    }

    fn list_all_nonces(&self) -> Result<Vec<(Vec<u8>, u64)>, ChainError> {
        let mut merged: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        for (k, v) in self.base.list_all_nonces()? {
            merged.insert(k, v);
        }
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        for (k, n) in &o.nonces {
            merged.insert(k.clone(), *n);
        }
        drop(o);
        Ok(merged.into_iter().collect())
    }

    fn is_admin(&self, addr: &Address) -> Result<bool, ChainError> {
        let k = adm_key(addr);
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        if let Some(op) = o.admins.get(&k) {
            return Ok(matches!(op, Op::Put(_)));
        }
        drop(o);
        self.base.is_admin(addr)
    }

    fn get_record(
        &self,
        id: &RegistryId,
        name: &str,
        kind: RecordKind,
    ) -> Result<Option<DnsRecord>, ChainError> {
        if kind == RecordKind::A {
            return Ok(self.get_domain(id, name)?.map(DnsRecord::A));
        }
        let k = rec_key(id, kind, name);
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        if let Some(op) = o.records.get(&k) {
            return match op {
                Op::Put(bytes) => Ok(Some(decode(bytes)?)),
                Op::Delete => Ok(None),
            };
        }
        drop(o);
        self.base.get_record(id, name, kind)
    }

    fn list_records_non_a(
        &self,
        id: &RegistryId,
    ) -> Result<Vec<(String, DnsRecord)>, ChainError> {
        let prefix = rec_prefix_for_reg(id);
        let mut map: BTreeMap<Vec<u8>, Option<DnsRecord>> = BTreeMap::new();
        for (name, rec) in self.base.list_records_non_a(id)? {
            map.insert(rec_key(id, rec.kind(), &name), Some(rec));
        }
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        for (k, op) in o.records.range(prefix.clone()..) {
            if !k.starts_with(&prefix) {
                break;
            }
            match op {
                Op::Put(bytes) => {
                    map.insert(k.clone(), Some(decode(bytes)?));
                }
                Op::Delete => {
                    map.insert(k.clone(), None);
                }
            }
        }
        drop(o);
        let mut out = Vec::new();
        for (k, v) in map {
            if let Some(rec) = v {
                // k = rec_prefix_for_reg (24) + kind byte (1) + name bytes
                let name =
                    String::from_utf8_lossy(&k[prefix.len() + 1..]).into_owned();
                out.push((name, rec));
            }
        }
        Ok(out)
    }

    fn resolve_records_everywhere(
        &self,
        name: &str,
        kind: RecordKind,
    ) -> Result<Vec<(RegistryId, DnsRecord)>, ChainError> {
        if kind == RecordKind::A {
            return Ok(self
                .resolve_domain_everywhere(name)?
                .into_iter()
                .map(|(r, ip)| (r, DnsRecord::A(ip)))
                .collect());
        }
        // Base already uses its own ridx prefix scan; merge with
        // overlay-level edits for this (name, kind).
        let mut map: BTreeMap<[u8; 20], Option<DnsRecord>> = BTreeMap::new();
        for (id, rec) in self.base.resolve_records_everywhere(name, kind)? {
            map.insert(id.as_address().0, Some(rec));
        }
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        for (k, op) in &o.records {
            // rec_key: "rec:" (4) + 20 addr + 1 kind + name
            if k.len() < 4 + 20 + 1 || !k.starts_with(b"rec:") {
                continue;
            }
            if k[4 + 20] != kind.as_u8() {
                continue;
            }
            let rec_name = match std::str::from_utf8(&k[4 + 20 + 1..]) {
                Ok(s) => s,
                Err(_) => continue,
            };
            if rec_name != name {
                continue;
            }
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&k[4..4 + 20]);
            match op {
                Op::Put(bytes) => {
                    map.insert(addr, Some(decode(bytes)?));
                }
                Op::Delete => {
                    map.insert(addr, None);
                }
            }
        }
        drop(o);
        Ok(map
            .into_iter()
            .filter_map(|(a, v)| v.map(|rec| (RegistryId::new(Address(a)), rec)))
            .collect())
    }

    fn resolve_domain_everywhere(
        &self,
        target_domain: &str,
    ) -> Result<Vec<(RegistryId, String)>, ChainError> {
        // Start with whatever the base knows via its own index.
        let mut map: BTreeMap<[u8; 20], Option<String>> = BTreeMap::new();
        for (id, ip) in self.base.resolve_domain_everywhere(target_domain)? {
            map.insert(id.as_address().0, Some(ip));
        }
        // Overlay edits for this exact domain — one block's worth of
        // ops, cheap to scan linearly.
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        for (k, op) in &o.domains {
            // dom_key: b"dom:" (4) + 20 addr + b":" + domain bytes.
            if k.len() < 4 + 20 + 1 || !k.starts_with(b"dom:") {
                continue;
            }
            let d = match std::str::from_utf8(&k[4 + 20 + 1..]) {
                Ok(s) => s,
                Err(_) => continue,
            };
            if d != target_domain {
                continue;
            }
            let mut addr_bytes = [0u8; 20];
            addr_bytes.copy_from_slice(&k[4..4 + 20]);
            match op {
                Op::Put(ip) => {
                    map.insert(addr_bytes, Some(ip.clone()));
                }
                Op::Delete => {
                    map.insert(addr_bytes, None);
                }
            }
        }
        drop(o);
        Ok(map
            .into_iter()
            .filter_map(|(a, v)| v.map(|ip| (RegistryId::new(Address(a)), ip)))
            .collect())
    }

    fn list_admins(&self) -> Result<Vec<(Address, PublicKey)>, ChainError> {
        let mut map: BTreeMap<Vec<u8>, Option<PublicKey>> = BTreeMap::new();
        for (addr, pk) in self.base.list_admins()? {
            map.insert(adm_key(&addr), Some(pk));
        }
        let o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        for (k, op) in &o.admins {
            match op {
                Op::Put(bytes) => {
                    map.insert(k.clone(), Some(decode(bytes)?));
                }
                Op::Delete => {
                    map.insert(k.clone(), None);
                }
            }
        }
        drop(o);
        let mut out = Vec::new();
        for (k, v) in map {
            if let Some(pk) = v {
                let mut addr_bytes = [0u8; 20];
                addr_bytes.copy_from_slice(&k[4..4 + 20]);
                out.push((Address(addr_bytes), pk));
            }
        }
        Ok(out)
    }

    fn state_root(&self) -> Result<Hash, ChainError> {
        // Order MUST match MemState::state_root and SledState::state_root:
        // reg → dom → rec → non → adm.
        let mut buf = Vec::with_capacity(4096);
        self.each_registry(|k, v| {
            buf.extend_from_slice(k);
            buf.extend_from_slice(v);
        })?;
        self.each_domain(|k, v| {
            buf.extend_from_slice(k);
            buf.extend_from_slice(v);
        })?;
        self.each_record(|k, v| {
            buf.extend_from_slice(k);
            buf.extend_from_slice(v);
        })?;
        self.each_nonce(|k, n| {
            buf.extend_from_slice(k);
            buf.extend_from_slice(&n.to_be_bytes());
        })?;
        self.each_admin(|k, v| {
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
        let visible_domains = self.list_domains(id)?;
        let visible_records = self.list_records_non_a(id)?;
        let mut o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        o.registries.insert(reg_key(id), Op::Delete);
        for (domain, _ip) in visible_domains {
            o.domains.insert(dom_key(id, &domain), Op::Delete);
        }
        for (name, rec) in visible_records {
            o.records.insert(rec_key(id, rec.kind(), &name), Op::Delete);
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

    fn put_record_raw(
        &self,
        id: &RegistryId,
        name: &str,
        record: &DnsRecord,
    ) -> Result<(), ChainError> {
        let kind = record.kind();
        debug_assert!(kind != RecordKind::A);
        let mut o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        o.records
            .insert(rec_key(id, kind, name), Op::Put(encode(record)?));
        Ok(())
    }

    fn delete_record_raw(
        &self,
        id: &RegistryId,
        name: &str,
        kind: RecordKind,
    ) -> Result<(), ChainError> {
        debug_assert!(kind != RecordKind::A);
        let mut o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        o.records.insert(rec_key(id, kind, name), Op::Delete);
        Ok(())
    }

    fn set_nonce(&self, addr: &Address, n: u64) -> Result<(), ChainError> {
        let mut o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        o.nonces.insert(non_key(addr), n);
        Ok(())
    }

    fn put_admin(&self, pk: &PublicKey) -> Result<(), ChainError> {
        let addr = Address::from_public_key(pk);
        let mut o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        o.admins.insert(adm_key(&addr), Op::Put(encode(pk)?));
        Ok(())
    }

    fn delete_admin(&self, addr: &Address) -> Result<(), ChainError> {
        let mut o = self.overlay.lock().map_err(|e| ChainError::State(e.to_string()))?;
        o.admins.insert(adm_key(addr), Op::Delete);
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
    let _ = all_dom_prefix();
}
