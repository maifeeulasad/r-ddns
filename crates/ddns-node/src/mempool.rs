// Mempool: bounded FIFO of pending signed transactions, deduplicated by hash.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

use ddns_chain::SignedTx;
use ddns_crypto::Hash;

pub struct Mempool {
    inner: Mutex<Inner>,
    capacity: usize,
}

struct Inner {
    queue: VecDeque<SignedTx>,
    present: HashSet<Hash>,
}

impl Mempool {
    pub fn new(capacity: usize) -> Self {
        Mempool {
            inner: Mutex::new(Inner {
                queue: VecDeque::new(),
                present: HashSet::new(),
            }),
            capacity,
        }
    }

    /// Insert if not present; returns true if it was accepted.
    pub fn insert(&self, stx: SignedTx) -> bool {
        let digest = match stx.hash() {
            Ok(h) => h,
            Err(_) => return false,
        };
        let mut g = self.inner.lock().unwrap();
        if g.present.contains(&digest) {
            return false;
        }
        if g.queue.len() >= self.capacity {
            if let Some(dropped) = g.queue.pop_front() {
                if let Ok(h) = dropped.hash() {
                    g.present.remove(&h);
                }
            }
        }
        g.queue.push_back(stx);
        g.present.insert(digest);
        true
    }

    /// Drain up to `max` txs for inclusion in a block.
    pub fn drain(&self, max: usize) -> Vec<SignedTx> {
        let mut g = self.inner.lock().unwrap();
        let n = max.min(g.queue.len());
        let out: Vec<SignedTx> = g.queue.drain(..n).collect();
        for t in &out {
            if let Ok(h) = t.hash() {
                g.present.remove(&h);
            }
        }
        out
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
