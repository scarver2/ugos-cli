//! Which principal may do which action to which resource.
//!
//! The decision is default-deny and runs in a fixed order, so the first rule
//! that refuses is the one reported:
//!
//! 1. A protected resource is refused, whoever asks.
//! 2. The principal must hold a role whose action set names the action.
//! 3. A read of the host as a whole needs nothing more.
//! 4. A create needs a resource the record does not hold yet.
//! 5. Anything else needs a managed resource owned by the principal. An
//!    administrator acting on a resource it does not own needs a verified
//!    short-lived grant, and nobody else may do so at all.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::action::{Action, ActionClass};
use crate::id::ResourceKind;
use crate::ownership::Ownership;
use crate::principal::{Principal, Role};
use crate::refusal::{Refusal, RefusalCode};
use crate::request::Request;

/// Role to the action names it permits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Action names per role. A role missing here permits nothing.
    pub roles: BTreeMap<Role, BTreeSet<String>>,
}

const OBSERVER: &[&str] = &[
    "inventory.list",
    "diagnostics.run",
    "telemetry.snapshot",
    "compose.status",
];
const DEV_OPERATOR: &[&str] = &[
    "vm.create",
    "vm.start",
    "vm.stop",
    "vm.retire",
    "compose.create",
    "compose.start",
    "compose.stop",
    "compose.restart",
    "compose.remove",
];
const RESOURCE_MANAGER: &[&str] = &["vm.snapshot", "vm.revert"];

impl Default for Policy {
    /// The built-in matrix. Each role includes the ones below it, written out
    /// so the configuration file shows exactly what each role may do.
    fn default() -> Self {
        let set = |groups: &[&[&str]]| -> BTreeSet<String> {
            groups
                .iter()
                .flat_map(|g| g.iter().map(|s| (*s).to_owned()))
                .collect()
        };
        let mut roles = BTreeMap::new();
        let _ = roles.insert(Role::Observer, set(&[OBSERVER]));
        let _ = roles.insert(Role::DevOperator, set(&[OBSERVER, DEV_OPERATOR]));
        let _ = roles.insert(
            Role::ResourceManager,
            set(&[OBSERVER, DEV_OPERATOR, RESOURCE_MANAGER]),
        );
        let _ = roles.insert(
            Role::Administrator,
            set(&[OBSERVER, DEV_OPERATOR, RESOURCE_MANAGER]),
        );
        Self { roles }
    }
}

/// What the policy concluded for an allowed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Allowance {
    /// Allowed on the principal's own authority.
    Own,
    /// Allowed only because a grant was presented; the caller must verify it
    /// before acting.
    NeedsGrant,
}

impl Policy {
    /// Whether any of `principal`'s roles permits `action`.
    #[must_use]
    pub fn permits(&self, principal: &Principal, action: &Action) -> bool {
        principal.roles.iter().any(|role| {
            self.roles
                .get(role)
                .is_some_and(|set| set.contains(action.name()))
        })
    }

    /// Decide `request` for `principal` against `ownership`.
    ///
    /// # Errors
    ///
    /// Returns the [`Refusal`] of the first rule that refuses.
    pub fn authorize(
        &self,
        principal: &Principal,
        request: &Request,
        ownership: &Ownership,
    ) -> Result<Allowance, Refusal> {
        let resource = &request.resource;
        if ownership.is_protected(resource) {
            return Err(Refusal::new(
                RefusalCode::ProtectedResource,
                "the resource is protected",
            ));
        }
        if !self.permits(principal, &request.op) {
            return Err(Refusal::new(
                RefusalCode::RoleInsufficient,
                format!("no role of this principal permits {}", request.op.name()),
            ));
        }
        let class = request.op.class();
        if class == ActionClass::Read && resource.kind == ResourceKind::Host {
            return Ok(Allowance::Own);
        }
        if class == ActionClass::Create {
            return if ownership.get(resource).is_some() {
                Err(Refusal::new(
                    RefusalCode::AlreadyExists,
                    "a managed resource with that id already exists",
                ))
            } else {
                Ok(Allowance::Own)
            };
        }
        let Some(managed) = ownership.get(resource) else {
            return Err(Refusal::new(
                RefusalCode::Unmanaged,
                "the resource is not managed by this guard",
            ));
        };
        if managed.owner == principal.id {
            return Ok(Allowance::Own);
        }
        if principal.has(Role::Administrator) {
            return if request.grant.is_some() {
                Ok(Allowance::NeedsGrant)
            } else {
                Err(Refusal::new(
                    RefusalCode::GrantRequired,
                    "acting on another principal's resource needs a short-lived owner grant",
                ))
            };
        }
        Err(Refusal::new(
            RefusalCode::ForeignResource,
            "the resource belongs to another principal",
        ))
    }
}
