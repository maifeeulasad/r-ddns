// ddns-node: composes chain + consensus + p2p into a running node.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// OOP: the `Node` struct wraps a `Blockchain` (over a concrete state +
// engine), a `Network` trait object, a `Mempool`, and this node's
// signing key. The run loop is a set of tokio tasks that each own a
// single concern (gossip-in, block production, mempool reaping).

pub mod config;
pub mod mempool;
pub mod node;

pub use config::NodeConfig;
pub use mempool::Mempool;
pub use node::Node;
