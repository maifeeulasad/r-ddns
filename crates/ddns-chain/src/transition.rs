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

use ddns_crypto::{Address, PublicKey};

use crate::error::ChainError;
use crate::genesis::Genesis;
use crate::record::{DnsRecord, RecordKind};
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

        // (3) & (4) Dispatch by inner-variant of the envelope. A future
        //     envelope version is intentionally not handled here — a
        //     node that cannot interpret it simply fails this match
        //     and the block is rejected (safe-by-default).
        let inner = stx.tx.as_inner();
        match inner {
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
            Transaction::AddAdmin { new_admin, .. } => self.apply_add_admin(stx, new_admin),
            Transaction::RemoveAdmin { admin, .. } => self.apply_remove_admin(stx, admin),
            Transaction::RegisterRecord { registry, name, record, .. } => {
                self.apply_register_record(stx, registry, name, record)
            }
            Transaction::UpdateRecord { registry, name, record, .. } => {
                self.apply_update_record(stx, registry, name, record)
            }
            Transaction::UnregisterRecord { registry, name, kind, .. } => {
                self.apply_unregister_record(stx, registry, name, *kind)
            }
        }?;

        // (5) Commit the nonce bump last: if any op above failed, the
        //     signer's slot is still live.
        self.state.set_nonce(&signer_addr, expected + 1)?;
        Ok(())
    }

    // ---------- admin-only ---------------------------------------------------

    /// Admin set lives in state (seeded from Genesis.admins by
    /// `Blockchain::new`). Genesis is never consulted here for
    /// authorization — rotation would otherwise be a lie.
    fn signer_is_admin(&self, stx: &SignedTx) -> Result<bool, ChainError> {
        self.state.is_admin(&stx.signer_address())
    }

    fn require_admin(&self, stx: &SignedTx, op: &'static str) -> Result<(), ChainError> {
        if self.signer_is_admin(stx)? {
            Ok(())
        } else {
            Err(ChainError::Unauthorized {
                op,
                required: Role::Admin,
                actual: Role::Peer,
            })
        }
    }

    fn apply_add_admin(&self, stx: &SignedTx, new_admin: &PublicKey) -> Result<(), ChainError> {
        self.require_admin(stx, "AddAdmin")?;
        self.state.put_admin(new_admin)
    }

    fn apply_remove_admin(&self, stx: &SignedTx, target: &PublicKey) -> Result<(), ChainError> {
        self.require_admin(stx, "RemoveAdmin")?;
        let addr = Address::from_public_key(target);
        if !self.state.is_admin(&addr)? {
            return Err(ChainError::InvalidTx(format!(
                "cannot remove {addr}: not currently an admin"
            )));
        }
        // Refuse to empty the admin set — a locked-out chain is useless.
        // The check runs against the post-removal count.
        let current = self.state.list_admins()?.len();
        if current <= 1 {
            return Err(ChainError::InvalidTx(
                "refusing to remove the last admin (would permanently lock the chain)".into(),
            ));
        }
        self.state.delete_admin(&addr)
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
        // Admins may act on any registry — resolved via state, not genesis.
        if self.signer_is_admin(stx)? {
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
                actual: Role::Peer,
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

    // ---------- typed records ------------------------------------------------

    fn apply_register_record(
        &self,
        stx: &SignedTx,
        registry: &RegistryId,
        name: &str,
        record: &DnsRecord,
    ) -> Result<(), ChainError> {
        self.require_registry_owner(stx, registry, "RegisterRecord")?;
        validate_domain(name)?;
        record.validate().map_err(ChainError::InvalidTx)?;
        if self
            .state
            .get_record(registry, name, record.kind())?
            .is_some()
        {
            return Err(ChainError::InvalidTx(format!(
                "{} record for {name} already registered in {registry}",
                record.kind().as_str()
            )));
        }
        self.state.put_record(registry, name, record)
    }

    fn apply_update_record(
        &self,
        stx: &SignedTx,
        registry: &RegistryId,
        name: &str,
        record: &DnsRecord,
    ) -> Result<(), ChainError> {
        self.require_registry_owner(stx, registry, "UpdateRecord")?;
        validate_domain(name)?;
        record.validate().map_err(ChainError::InvalidTx)?;
        if self
            .state
            .get_record(registry, name, record.kind())?
            .is_none()
        {
            return Err(ChainError::InvalidTx(format!(
                "{} record for {name} not registered in {registry}",
                record.kind().as_str()
            )));
        }
        self.state.put_record(registry, name, record)
    }

    fn apply_unregister_record(
        &self,
        stx: &SignedTx,
        registry: &RegistryId,
        name: &str,
        kind: RecordKind,
    ) -> Result<(), ChainError> {
        self.require_registry_owner(stx, registry, "UnregisterRecord")?;
        if self.state.get_record(registry, name, kind)?.is_none() {
            return Err(ChainError::InvalidTx(format!(
                "{} record for {name} not registered in {registry}",
                kind.as_str()
            )));
        }
        self.state.delete_record(registry, name, kind)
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
