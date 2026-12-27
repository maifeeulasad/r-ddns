// Authorization roles for r-ddns transactions.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// Role is an ordered authority scale:
//   Peer           < RegistryOwner < Admin
//
// - Admin:          declared in Genesis; may create / delete / backfill
//                   any registry on the network.
// - RegistryOwner:  the owner of a specific registry; may register,
//                   update, and unregister domains inside it.
// - Peer:           any other participant; read-only on chain, free to
//                   gossip and resolve.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Role {
    Peer,
    RegistryOwner,
    Admin,
}

impl Role {
    /// `true` if this role is at least as privileged as `required`.
    pub fn satisfies(&self, required: Role) -> bool {
        *self >= required
    }
}
