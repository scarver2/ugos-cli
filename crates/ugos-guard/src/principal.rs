//! Who is asking, as the transport established it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::id::CanonicalId;
use crate::refusal::{Refusal, RefusalCode};

/// A principal's stable name, such as `worker-1`.
pub type PrincipalId = CanonicalId;

/// What a principal may do, from least to most.
///
/// Roles are additive sets of actions defined in [`crate::policy`]; a higher
/// role does not silently imply ownership of anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Reads inventory, telemetry and diagnostics. Changes nothing.
    Observer,
    /// Creates, runs and retires its own disposable resources.
    DevOperator,
    /// Manages resources it owns, including snapshots and reverts.
    ResourceManager,
    /// The owner's role. Still bound by the protected list; its destructive
    /// actions on resources it does not own need a short-lived grant.
    Administrator,
}

/// An authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// The stable name.
    pub id: PrincipalId,
    /// The roles held.
    pub roles: BTreeSet<Role>,
}

impl Principal {
    /// Whether the principal holds `role`.
    #[must_use]
    pub fn has(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id.as_str())
    }
}

/// The identity a transport vouched for, before it is mapped to a principal.
///
/// For an SSH forced command this is the argument the operator wrote into
/// `authorized_keys` for that key, never something the client typed. The
/// guard binary reads it from its own command line or environment, set by
/// the transport, and nowhere else.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TransportIdentity(pub String);

/// Operator-owned mapping from transport identities to principals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityMap {
    /// Transport identity to principal.
    pub principals: BTreeMap<String, Principal>,
}

impl IdentityMap {
    /// The principal for `identity`.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::UnknownPrincipal`] for an identity the map
    /// does not name. There is no default principal.
    pub fn resolve(&self, identity: &TransportIdentity) -> Result<Principal, Refusal> {
        self.principals.get(&identity.0).cloned().ok_or_else(|| {
            Refusal::new(
                RefusalCode::UnknownPrincipal,
                "the transport identity is not mapped to any principal",
            )
        })
    }
}
