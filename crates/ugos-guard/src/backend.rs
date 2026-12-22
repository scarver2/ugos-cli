//! What the guard calls once a request is allowed.
//!
//! The backend is the only part that talks to the NAS. It receives a request
//! the policy has already allowed, together with the ownership record entry,
//! and performs exactly the one action named. It must not widen it: no extra
//! flags, no fallback to a broader endpoint.

use std::future::Future;

use serde_json::Value;

use crate::id::ResourceRef;
use crate::ownership::Managed;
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
}

/// Performs allowed actions against a NAS.
pub trait Backend {
    /// Whether `resource` exists on the NAS right now, managed or not.
    ///
    /// A create is refused when this is true, so an unmanaged resource with
    /// the wanted id can never be adopted by creating over it.
    fn exists(&self, resource: &ResourceRef) -> impl Future<Output = Result<bool, Refusal>> + Send;

    /// Perform the action and return its result as JSON.
    fn execute(&self, ctx: Context<'_>) -> impl Future<Output = Result<Value, Refusal>> + Send;
}
