//! Why the guard said no.
//!
//! A refusal carries a stable machine-readable code and a sentence for a
//! person. The codes are part of the operation schema: a client may branch on
//! them, so a code is never renamed, only added.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The stable reason for a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RefusalCode {
    /// The request does not parse, names an unknown schema version, or
    /// carries a malformed identifier or parameter.
    InvalidRequest,
    /// The transport identity maps to no principal.
    UnknownPrincipal,
    /// The principal's roles do not include the action.
    RoleInsufficient,
    /// The resource is not in the guard's ownership record.
    Unmanaged,
    /// The resource is recorded as owned by another principal.
    ForeignResource,
    /// The resource is on the protected list and no action may touch it.
    ProtectedResource,
    /// A resource to be created already exists.
    AlreadyExists,
    /// The action would exceed a quota.
    QuotaExceeded,
    /// A parameter asks for something the policy forbids outright, such as a
    /// host mount, a privileged container or an unapproved image.
    ForbiddenParameter,
    /// The action needs a short-lived owner grant that was not presented or
    /// did not verify.
    GrantRequired,
    /// The request id was already used.
    Replay,
    /// The resource changed between the check and the action.
    Conflict,
    /// The NAS refused or failed; nothing was decided against the caller.
    BackendError,
}

/// A refusal: code plus explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub struct Refusal {
    /// The stable code.
    pub code: RefusalCode,
    /// A sentence for a person. Never holds secrets.
    pub message: String,
    /// Local evidence from a read-only preflight. Never accept this from the wire.
    #[serde(skip)]
    pub(crate) create_not_sent: bool,
    /// The verified identity of a project that a failed update rolled back
    /// to its previous revision. Private to the guard, like the flag above.
    #[serde(skip)]
    pub(crate) rolled_back: Option<String>,
}

impl Refusal {
    /// A refusal with `code` and `message`.
    pub fn new(code: RefusalCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            create_not_sent: false,
            rolled_back: None,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = serde_json::to_value(self.code)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        write!(f, "refused ({code}): {}", self.message)
    }
}
