// ddns-resolver: DNS layer over r-ddns chain state.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// OOP: `DomainResolver` is a trait — "given a domain, return an IP".
// `ChainResolver` resolves from on-chain state (iterating registries,
// matching the first hit). The UDP/TCP DNS server depends only on the
// trait so a cached or layered resolver can wrap the chain impl.

pub mod resolver;
pub mod server;

pub use resolver::{ChainResolver, DomainResolver};
pub use server::DnsServer;
