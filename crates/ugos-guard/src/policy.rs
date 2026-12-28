//! Which principal may do which action to which resource.
//!
//! The decision is default-deny and runs in a fixed order, so the first rule
//! that refuses is the one reported:
//!
//! 1. The action must fit the kind of the resource named. [`Request::validate`]
//!    checks this too; it is repeated here so a request built in code cannot
//!    skip it.
//! 2. A protected resource is refused, whoever asks.
//! 3. The principal must hold a role whose action set names the action.
//! 4. A read of the host as a whole needs nothing more.
//! 5. A create needs a resource the record does not hold yet.
//! 6. Anything else needs a managed resource owned by the principal. An
//!    administrator acting on a resource it does not own needs a verified
//!    short-lived grant, and nobody else may do so at all.
//!
//! # The role matrix
//!
//! [`Policy::default`] is the built-in matrix. An operator may replace it with
//! a JSON file of the same shape, loaded through [`Policy::from_json`]:
//!
//! ```json
//! { "roles": { "observer": ["inventory.list", "diagnostics.run"] } }
//! ```
//!
//! Loading refuses an unknown field, an unknown role, an action name the
//! guard does not know (a typo would otherwise grant nothing and look as if
//! it granted something), a wildcard, a name listed twice for one role, and
//! an observer granted anything that changes state. Each action applies to
//! exactly one resource kind (see [`Action::resource_kind`]), so granting an
//! action is granting one operation on one kind; [`KNOWN_ACTIONS`] lists them.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::action::{Action, ActionClass};
use crate::id::ResourceKind;
use crate::ownership::Ownership;
use crate::principal::{Principal, Role};
use crate::refusal::{Refusal, RefusalCode};
use crate::request::Request;

/// Every action name the guard knows, with the kind it applies to and how
/// much it changes. A policy may name these and nothing else.
pub const KNOWN_ACTIONS: &[(&str, ResourceKind, ActionClass)] = &[
    ("inventory.list", ResourceKind::Host, ActionClass::Read),
    ("diagnostics.run", ResourceKind::Host, ActionClass::Read),
    ("telemetry.snapshot", ResourceKind::Host, ActionClass::Read),
    ("vm.create", ResourceKind::Vm, ActionClass::Create),
    ("vm.start", ResourceKind::Vm, ActionClass::Operate),
    ("vm.stop", ResourceKind::Vm, ActionClass::Operate),
    ("vm.snapshot", ResourceKind::Vm, ActionClass::Operate),
    ("vm.revert", ResourceKind::Vm, ActionClass::Destroy),
    ("vm.retire", ResourceKind::Vm, ActionClass::Destroy),
    (
        "compose.create",
        ResourceKind::ComposeProject,
        ActionClass::Create,
    ),
    (
        "compose.update",
        ResourceKind::ComposeProject,
        ActionClass::Operate,
    ),
    (
        "compose.start",
        ResourceKind::ComposeProject,
        ActionClass::Operate,
    ),
    (
        "compose.stop",
        ResourceKind::ComposeProject,
        ActionClass::Operate,
    ),
    (
        "compose.restart",
        ResourceKind::ComposeProject,
        ActionClass::Operate,
    ),
    (
        "compose.status",
        ResourceKind::ComposeProject,
        ActionClass::Read,
    ),
    (
        "compose.logs",
        ResourceKind::ComposeProject,
        ActionClass::Read,
    ),
    (
        "compose.remove",
        ResourceKind::ComposeProject,
        ActionClass::Destroy,
    ),
];

fn known(name: &str) -> Option<(ResourceKind, ActionClass)> {
    KNOWN_ACTIONS
        .iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, kind, class)| (*kind, *class))
}

/// Role to the action names it permits.
///
/// Deserializing applies the checks of [`Policy::from_json`], so a policy
/// that came from a file always holds known names only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PolicyFile")]
pub struct Policy {
    /// Action names per role. A role missing here permits nothing.
    pub roles: BTreeMap<Role, BTreeSet<String>>,
}

/// The file form of [`Policy`], before it is checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(deserialize_with = "crate::unique_map::deserialize")]
    roles: BTreeMap<Role, Vec<String>>,
}

/// Why a policy was not loaded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("policy refused: {0}")]
pub struct PolicyError(pub String);

impl TryFrom<PolicyFile> for Policy {
    type Error = PolicyError;

    fn try_from(file: PolicyFile) -> Result<Self, Self::Error> {
        let mut roles = BTreeMap::new();
        for (role, names) in file.roles {
            let mut set = BTreeSet::new();
            for name in names {
                if !set.insert(name.clone()) {
                    return Err(PolicyError(format!(
                        "{name:?} is listed twice for one role"
                    )));
                }
            }
            let _ = roles.insert(role, set);
        }
        let policy = Self { roles };
        policy.validate()?;
        Ok(policy)
    }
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
    "compose.update",
    "compose.start",
    "compose.stop",
    "compose.restart",
    // A read, but not an observer's: application logs can hold secrets.
    "compose.logs",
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
    /// Parse and check a policy from JSON.
    ///
    /// # Errors
    ///
    /// Returns a [`PolicyError`] for anything [`Policy::validate`] refuses, a
    /// name listed twice, or JSON that does not have the policy's shape.
    pub fn from_json(text: &str) -> Result<Self, PolicyError> {
        serde_json::from_str(text).map_err(|e| PolicyError(e.to_string()))
    }

    /// Check that every name is a [known action](KNOWN_ACTIONS) and that the
    /// observer role changes nothing.
    ///
    /// # Errors
    ///
    /// Returns a [`PolicyError`] naming the first problem.
    pub fn validate(&self) -> Result<(), PolicyError> {
        for (role, names) in &self.roles {
            for name in names {
                let Some((_, class)) = known(name) else {
                    return Err(PolicyError(format!(
                        "{name:?} is not an action this guard knows"
                    )));
                };
                if *role == Role::Observer && class != ActionClass::Read {
                    return Err(PolicyError(format!(
                        "the observer role may only read, not {name}"
                    )));
                }
            }
        }
        Ok(())
    }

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
        request.op.check_kind(resource.kind)?;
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
        if managed.resource != *resource {
            // The record is keyed by `kind:id`; an entry whose own resource
            // differs from its key was edited by hand and proves nothing.
            return Err(Refusal::new(
                RefusalCode::Conflict,
                "the ownership record entry does not match the resource",
            ));
        }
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
