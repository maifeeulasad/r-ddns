// TCP-based gossip implementation.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// Wire format: 4-byte big-endian length prefix, then a bincode-encoded
// NetworkMessage. Each node runs a listener; peers are long-lived TCP
// streams. Inbound messages are deduped via a bounded LRU of digest
// hashes and then (a) delivered locally and (b) re-flooded to every
// other peer. This is intentionally simple; a libp2p + gossipsub drop-in
// is a future task behind the same `Network` trait.

use async_trait::async_trait;
use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, info, warn};

use ddns_crypto::Hash;

use crate::message::NetworkMessage;
use crate::network::Network;

const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024; // 8 MiB per message
const SEEN_CAPACITY: usize = 4096;

struct SeenCache {
    set: HashSet<Hash>,
    order: VecDeque<Hash>,
    cap: usize,
}

impl SeenCache {
    fn new(cap: usize) -> Self {
        SeenCache { set: HashSet::new(), order: VecDeque::new(), cap }
    }
    /// Returns true iff this digest was not seen before (and records it).
    fn insert(&mut self, h: Hash) -> bool {
        if self.set.contains(&h) {
            return false;
        }
        if self.order.len() == self.cap {
            if let Some(evict) = self.order.pop_front() {
                self.set.remove(&evict);
            }
        }
        self.set.insert(h);
        self.order.push_back(h);
        true
    }
}

type PeerSender = mpsc::UnboundedSender<Vec<u8>>;

struct Peers {
    senders: Vec<(SocketAddr, PeerSender)>,
}

impl Peers {
    fn new() -> Self {
        Peers { senders: Vec::new() }
    }
    fn add(&mut self, addr: SocketAddr, tx: PeerSender) {
        self.senders.push((addr, tx));
    }
    fn prune_closed(&mut self) {
        self.senders.retain(|(_, s)| !s.is_closed());
    }
    fn count(&self) -> usize {
        self.senders.len()
    }
    fn broadcast(&self, bytes: &[u8]) {
        for (_, tx) in &self.senders {
            let _ = tx.send(bytes.to_vec());
        }
    }
}

pub struct TcpGossip {
    chain_id: String,
    listen_addr: SocketAddr,
    peers: Arc<Mutex<Peers>>,
    seen: Arc<Mutex<SeenCache>>,
    inbound_tx: mpsc::UnboundedSender<NetworkMessage>,
    inbound_rx: Mutex<Option<mpsc::UnboundedReceiver<NetworkMessage>>>,
}

impl TcpGossip {
    pub fn new(chain_id: impl Into<String>, listen_addr: SocketAddr) -> Self {
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        TcpGossip {
            chain_id: chain_id.into(),
            listen_addr,
            peers: Arc::new(Mutex::new(Peers::new())),
            seen: Arc::new(Mutex::new(SeenCache::new(SEEN_CAPACITY))),
            inbound_tx,
            inbound_rx: Mutex::new(Some(inbound_rx)),
        }
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }
}

fn encode_frame(msg: &NetworkMessage) -> anyhow::Result<Vec<u8>> {
    let payload = bincode::serialize(msg)?;
    if payload.len() > MAX_FRAME_BYTES {
        anyhow::bail!("frame too large: {}", payload.len());
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

async fn spawn_peer(
    stream: TcpStream,
    addr: SocketAddr,
    peers: Arc<Mutex<Peers>>,
    seen: Arc<Mutex<SeenCache>>,
    inbound: mpsc::UnboundedSender<NetworkMessage>,
    chain_id: String,
) {
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    {
        let mut p = peers.lock().await;
        p.add(addr, out_tx.clone());
    }

    // Send Hello immediately.
    if let Ok(bytes) = encode_frame(&NetworkMessage::Hello {
        chain_id: chain_id.clone(),
    }) {
        let _ = out_tx.send(bytes);
    }

    let (mut read_half, mut write_half) = stream.into_split();

    // Writer task: pulls bytes off out_rx, pushes to socket.
    let writer = tokio::spawn(async move {
        while let Some(bytes) = out_rx.recv().await {
            if write_half.write_all(&bytes).await.is_err() {
                break;
            }
        }
    });

    // Reader loop.
    let peers_cl = peers.clone();
    let seen_cl = seen.clone();
    let chain_id_cl = chain_id.clone();
    let reader = tokio::spawn(async move {
        // Peers must prove they're on this chain before any tx/block
        // crosses into our mempool. Until the first Hello matches, we
        // drop every frame.
        let mut handshook = false;
        loop {
            // tokio's split gives us a ReadHalf, but our helper takes a
            // &mut TcpStream. Reimplement framing on ReadHalf inline.
            let mut lenbuf = [0u8; 4];
            match read_half.read_exact(&mut lenbuf).await {
                Ok(_) => {}
                Err(_) => break,
            }
            let len = u32::from_be_bytes(lenbuf) as usize;
            if len > MAX_FRAME_BYTES {
                warn!(len, "oversize frame; dropping peer");
                break;
            }
            let mut buf = vec![0u8; len];
            if read_half.read_exact(&mut buf).await.is_err() {
                break;
            }
            let msg: NetworkMessage = match bincode::deserialize(&buf) {
                Ok(m) => m,
                Err(e) => {
                    warn!(error = %e, "malformed frame");
                    continue;
                }
            };

            if let NetworkMessage::Hello { chain_id: peer_id } = &msg {
                if peer_id != &chain_id_cl {
                    warn!(
                        peer = %addr,
                        expected = %chain_id_cl,
                        got = %peer_id,
                        "chain_id mismatch; dropping peer",
                    );
                    break;
                }
                handshook = true;
                // Hello is not re-flooded and not surfaced to the node.
                continue;
            }
            if !handshook {
                warn!(peer = %addr, kind = msg.kind(), "pre-handshake frame; dropping peer");
                break;
            }

            // Dedup.
            let digest = msg.digest();
            let fresh = {
                let mut s = seen_cl.lock().await;
                s.insert(digest)
            };
            if !fresh {
                continue;
            }

            debug!(kind = msg.kind(), peer = %addr, "gossip in");

            // Deliver locally.
            let _ = inbound.send(msg.clone());

            // Re-flood (skip self; a tiny flood suffices for a devnet).
            if let Ok(bytes) = encode_frame(&msg) {
                let p = peers_cl.lock().await;
                p.broadcast(&bytes);
            }
        }
    });

    let _ = tokio::join!(writer, reader);
    let mut p = peers.lock().await;
    p.prune_closed();
}

#[async_trait]
impl Network for TcpGossip {
    async fn start(&self) -> anyhow::Result<()> {
        let listener = TcpListener::bind(self.listen_addr).await?;
        info!(addr = %self.listen_addr, "p2p listening");
        let peers = self.peers.clone();
        let seen = self.seen.clone();
        let inbound = self.inbound_tx.clone();
        let chain_id = self.chain_id.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, addr)) => {
                        info!(peer = %addr, "peer connected (inbound)");
                        tokio::spawn(spawn_peer(
                            stream,
                            addr,
                            peers.clone(),
                            seen.clone(),
                            inbound.clone(),
                            chain_id.clone(),
                        ));
                    }
                    Err(e) => {
                        warn!(error = %e, "accept failed");
                    }
                }
            }
        });
        Ok(())
    }

    async fn connect(&self, addr: SocketAddr) -> anyhow::Result<()> {
        let stream = TcpStream::connect(addr).await?;
        info!(peer = %addr, "peer connected (outbound)");
        tokio::spawn(spawn_peer(
            stream,
            addr,
            self.peers.clone(),
            self.seen.clone(),
            self.inbound_tx.clone(),
            self.chain_id.clone(),
        ));
        Ok(())
    }

    async fn broadcast(&self, msg: NetworkMessage) -> anyhow::Result<()> {
        // Record our own send so we don't re-deliver echoes to ourselves.
        let digest = msg.digest();
        {
            let mut s = self.seen.lock().await;
            s.insert(digest);
        }
        let bytes = encode_frame(&msg)?;
        let p = self.peers.lock().await;
        p.broadcast(&bytes);
        Ok(())
    }

    fn inbound(&self) -> mpsc::UnboundedReceiver<NetworkMessage> {
        self.inbound_rx
            .try_lock()
            .ok()
            .and_then(|mut g| g.take())
            .expect("inbound() can only be called once per TcpGossip")
    }

    fn peer_count(&self) -> usize {
        // Best-effort peek without async context.
        self.peers
            .try_lock()
            .map(|p| p.count())
            .unwrap_or_default()
    }
}
