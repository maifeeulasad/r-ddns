// Network trait.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>

use async_trait::async_trait;
use std::net::SocketAddr;
use tokio::sync::mpsc;

use crate::message::NetworkMessage;

/// Abstract gossip overlay. Implementations propagate `NetworkMessage`s
/// to all connected peers and surface inbound messages on a channel.
#[async_trait]
pub trait Network: Send + Sync {
    /// Start listening and accept inbound peer connections.
    async fn start(&self) -> anyhow::Result<()>;

    /// Dial a peer and keep the connection open.
    async fn connect(&self, addr: SocketAddr) -> anyhow::Result<()>;

    /// Broadcast a message to all connected peers.
    async fn broadcast(&self, msg: NetworkMessage) -> anyhow::Result<()>;

    /// Receiver for inbound messages (already deduplicated by digest).
    fn inbound(&self) -> mpsc::UnboundedReceiver<NetworkMessage>;

    /// Number of currently connected peers.
    fn peer_count(&self) -> usize;
}
