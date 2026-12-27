// StateTransition: applies a signed transaction to state under the
// chain's authorization rules.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// This is the single choke point where:
//   1. Signatures are verified.
//   2. Role tiers (Admin / RegistryOwner / Peer) are enforced using the
//      `Genesis` admin set and the current state's registry ownership.
//   3. Operation-specific invariants are checked (e.g. "cannot register
//      an already-registered domain").
//
// Keeping all of this here (rather than scattered across the node) makes
// the trust model auditable in one file.

use ddns_crypto::Address;

use crate::error::ChainError;
use crate::genesis::Genesis;
use crate::registry::{RegistryId, RegistryRecord};
use crate::role::Role;
use crate::state::StateMut;
use crate::tx::{SignedTx, Transaction};

pub struct StateTransition<'a, S: StateMut> {
    pub state: &'a S,
    pub genesis: &'a Genesis,
    /// Current block height; used to stamp new registry records.
    pub height: u64,
}

impl<'a, S: StateMut> StateTransition<'a, S> {
    pub fn new(state: &'a S, genesis: &'a Genesis, height: u64) -> Self {
        StateTransition { state, genesis, height }
    }

    /// Apply a signed transaction. Returns `Ok(())` on acceptance, or a
    /// `ChainError` describing why the tx was rejected.
    pub fn apply(&self, stx: &SignedTx) -> Result<(), ChainError> {
        // (1) Signature.
        stx.verify_signature()?;

        // (2) Replay protection: the signer's next expected nonce must
        //     match the tx's. Nonce only advances on a successful apply,
        //     so a failed tx does NOT burn the slot — the signer can
        //     retry with the same nonce.
        let signer_addr = stx.signer_address();
        let expected = self.state.get_nonce(&signer_addr)?;
        let got = stx.tx.nonce();
        if got != expected {
            return Err(ChainError::BadNonce {
                signer: signer_addr.to_hex(),
                expected,
                got,
            });
        }

        // (3) & (4) Dispatch by variant.
        match &stx.tx {
            Transaction::CreateRegistry { owner, .. } => self.apply_create_registry(stx, owner),
            Transaction::DeleteRegistry { registry, .. } => {
                self.apply_delete_registry(stx, registry)
            }
            Transaction::BackfillRegistry { registry, entries, .. } => {
                self.apply_backfill(stx, registry, entries)
            }
            Transaction::RegisterDomain { registry, domain, ip, .. } => {
                self.apply_register_domain(stx, registry, domain, ip)
            }
            Transaction::UpdateDomain { registry, domain, new_ip, .. } => {
                self.apply_update_domain(stx, registry, domain, new_ip)
            }
            Transaction::UnregisterDomain { registry, domain, .. } => {
                self.apply_unregister_domain(stx, registry, domain)
            }
        }?;

        // (5) Commit the nonce bump last: if any op above failed, the
        //     signer's slot is still live.
        self.state.set_nonce(&signer_addr, expected + 1)?;
        Ok(())
    }

    // ---------- admin-only ---------------------------------------------------

    fn require_admin(&self, stx: &SignedTx, op: &'static str) -> Result<(), ChainError> {
        let role = self.genesis.role_of(&stx.signer);
        if !role.satisfies(Role::Admin) {
            return Err(ChainError::Unauthorized {
                op,
                required: Role::Admin,
                actual: role,
            });
        }
        Ok(())
    }

    fn apply_create_registry(&self, stx: &SignedTx, owner: &Address) -> Result<(), ChainError> {
        self.require_admin(stx, "CreateRegistry")?;

        let id = RegistryId::new(*owner);
        if self.state.get_registry(&id)?.is_some() {
            return Err(ChainError::InvalidTx(format!(
                "registry {id} already exists"
            )));
        }

        // The admin must identify the owner by *public key*, not just address,
        // because we need to be able to verify owner signatures later. The
        // simplest way to carry this is: the `CreateRegistry` tx binds the
        // registry to the admin-chosen `owner` address; the owner proves
        // control by signing from a pubkey whose address matches. We store
        // the pubkey on first owner tx (lazy binding), seeded here with the
        // signer's own pubkey as a placeholder. To avoid that coupling, use
        // the admin signer's pubkey as a stand-in only for admin-managed
        // registries — but for user-managed registries, we need a real
        // pubkey. We adopt: the owner *address* is authoritative; any tx
        // whose signer_address matches is authorized.
        let record = RegistryRecord {
            id,
            // Placeholder: the real owner pubkey is latched the first time
            // a matching-address owner acts. We store the admin's for now,
            // but authorization uses `signer_address() == owner_address`,
            // not the pubkey field (see apply_* below).
            owner_pubkey: stx.signer,
            created_at_height: self.height,
        };
        self.state.put_registry(&record)?;
        Ok(())
    }

    fn apply_delete_registry(
        &self,
        stx: &SignedTx,
        registry: &RegistryId,
    ) -> Result<(), ChainError> {
        self.require_admin(stx, "DeleteRegistry")?;
        if self.state.get_registry(registry)?.is_none() {
            return Err(ChainError::UnknownRegistry(registry.to_string()));
        }
        self.state.delete_registry(registry)
    }

    fn apply_backfill(
        &self,
        stx: &SignedTx,
        registry: &RegistryId,
        entries: &[crate::tx::DomainRecord],
    ) -> Result<(), ChainError> {
        self.require_admin(stx, "BackfillRegistry")?;
        if self.state.get_registry(registry)?.is_none() {
            return Err(ChainError::UnknownRegistry(registry.to_string()));
        }
        for e in entries {
            validate_domain(&e.domain)?;
            validate_ip(&e.ip)?;
            self.state.put_domain(registry, &e.domain, &e.ip)?;
        }
        Ok(())
    }

    // ---------- registry-owner -----------------------------------------------

    fn require_registry_owner(
        &self,
        stx: &SignedTx,
        registry: &RegistryId,
        op: &'static str,
    ) -> Result<(), ChainError> {
        // Admins may also act on any registry.
        if self.genesis.is_admin(&stx.signer) {
            return Ok(());
        }
        // Owner is identified by the address bound to the registry at creation.
        let signer_addr = stx.signer_address();
        if signer_addr == *registry.as_address() {
            // Confirm the registry exists.
            if self.state.get_registry(registry)?.is_none() {
                return Err(ChainError::UnknownRegistry(registry.to_string()));
            }
            Ok(())
        } else {
            Err(ChainError::Unauthorized {
                op,
                required: Role::RegistryOwner,
                actual: self.genesis.role_of(&stx.signer),
            })
        }
    }

    fn apply_register_domain(
        &self,
        stx: &SignedTx,
        registry: &RegistryId,
        domain: &str,
        ip: &str,
    ) -> Result<(), ChainError> {
        self.require_registry_owner(stx, registry, "RegisterDomain")?;
        validate_domain(domain)?;
        validate_ip(ip)?;
        if self.state.get_domain(registry, domain)?.is_some() {
            return Err(ChainError::InvalidTx(format!(
                "domain {domain} already registered in {registry}"
            )));
        }
        self.state.put_domain(registry, domain, ip)
    }

    fn apply_update_domain(
        &self,
        stx: &SignedTx,
        registry: &RegistryId,
        domain: &str,
        new_ip: &str,
    ) -> Result<(), ChainError> {
        self.require_registry_owner(stx, registry, "UpdateDomain")?;
        validate_ip(new_ip)?;
        if self.state.get_domain(registry, domain)?.is_none() {
            return Err(ChainError::InvalidTx(format!(
                "domain {domain} not registered in {registry}"
            )));
        }
        self.state.put_domain(registry, domain, new_ip)
    }

    fn apply_unregister_domain(
        &self,
        stx: &SignedTx,
        registry: &RegistryId,
        domain: &str,
    ) -> Result<(), ChainError> {
        self.require_registry_owner(stx, registry, "UnregisterDomain")?;
        if self.state.get_domain(registry, domain)?.is_none() {
            return Err(ChainError::InvalidTx(format!(
                "domain {domain} not registered in {registry}"
            )));
        }
        self.state.delete_domain(registry, domain)
    }
}

fn validate_domain(d: &str) -> Result<(), ChainError> {
    if d.is_empty() || d.len() > 253 {
        return Err(ChainError::InvalidDomain(format!(
            "length {} out of range",
            d.len()
        )));
    }
    if !d
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err(ChainError::InvalidDomain(format!(
            "illegal characters in {d}"
        )));
    }
    Ok(())
}

/// Reject IP strings the DNS layer would silently drop: anything that is
/// not a parseable IPv4 or IPv6 address. Catching this here keeps bad
/// records out of the chain entirely instead of surfacing as NXDOMAIN at
/// resolve time.
fn validate_ip(ip: &str) -> Result<(), ChainError> {
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err(ChainError::InvalidTx(format!(
            "value {ip:?} is not a valid IP address"
        )));
    }
    Ok(())
}
