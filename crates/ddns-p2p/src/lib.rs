// ddns-p2p: gossip overlay.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// OOP: `Network` is the abstract interface the node depends on;
// `TcpGossip` is the current implementation. A libp2p / QUIC
// implementation can replace it without changing the node.

pub mod message;
pub mod network;
pub mod tcp;

pub use message::NetworkMessage;
pub use network::Network;
pub use tcp::TcpGossip;
