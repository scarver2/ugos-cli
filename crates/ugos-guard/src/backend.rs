//! What the guard calls once a request is allowed.
//!
//! The backend is the only part that talks to the NAS. It receives a request
//! the policy has already allowed, together with the ownership record entry,
//! and performs exactly the one action named. It must not widen it: no extra
//! flags, no fallback to a broader endpoint.

use std::future::Future;

use serde_json::Value;

use crate::capacity::Reservation;
use crate::id::ResourceRef;
use crate::ownership::{Managed, Ownership};
use crate::principal::Principal;
use crate::refusal::Refusal;
use crate::request::Request;

/// One allowed request, as handed to a backend.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    /// Who asked.
    pub principal: &'a Principal,
    /// What was asked.
    pub request: &'a Request,
    /// The ownership record of the resource, absent for a create.
    pub managed: Option<&'a Managed>,
    /// The whole record, for quota checks across the principal's resources.
    pub ownership: &'a Ownership,
}

/// What a backend reports after a successful action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    /// The result, as JSON, for the caller.
    pub result: Value,
    /// For a create: the NAS's own id for the new resource (for example the
    /// internal name UGOS gave a VM), kept in the ownership record so later
    /// actions address exactly that resource.
    pub backend_id: Option<String>,
}

impl Done {
    /// A result with no backend id.
    #[must_use]
    pub const fn result(result: Value) -> Self {
        Self {
            result,
            backend_id: None,
        }
    }
}

/// Performs allowed actions against a NAS.
pub trait Backend {
    /// Whether `resource` exists on the NAS right now, managed or not.
    ///
    /// A create is refused when this is true, so an unmanaged resource with
    /// the wanted id can never be adopted by creating over it.
    fn exists(&self, resource: &ResourceRef) -> impl Future<Output = Result<bool, Refusal>> + Send;

    /// Whether the NAS can carry `request` beside everything in `ownership`,
    /// and what to record for it before it is sent.
    ///
    /// Asked under the same lock as the action itself. A refusal means nothing
    /// is sent. Returns `None` when the request is given nothing new.
    fn reserve(
        &self,
        request: &Request,
        ownership: &Ownership,
    ) -> impl Future<Output = Result<Option<Reservation>, Refusal>> + Send;

    /// Perform the action and return its result as JSON.
    fn execute(&self, ctx: Context<'_>) -> impl Future<Output = Result<Done, Refusal>> + Send;
}
