//! Policy enforcement, ownership and audit receipts for scoped UGOS operations.
//!
//! The UGOS web API knows one kind of caller: a signed-in account, usually an
//! administrator, that may do everything the web UI offers. Handing that
//! session to an automated worker hands it everything. This crate is the
//! narrower door that sits in front of it.
//!
//! # Trust boundary
//!
//! The guard runs as its own process, apart from whatever produces the
//! request. It holds the NAS session, the ownership record and the audit log;
//! the requester holds none of them. Three things are never taken from the
//! request itself:
//!
//! - **Who is asking.** The caller's [`Principal`] comes from the transport
//!   that reached the guard (for example the key an SSH forced command was
//!   started for), mapped through an [`IdentityMap`] the operator controls.
//!   A principal named inside the request body is ignored.
//! - **Who owns a resource.** Ownership is the guard's own [`Ownership`]
//!   record, written when the guard created the resource. A display name, a
//!   Compose label or a VM description proves nothing.
//! - **What is allowed.** The [`Policy`] is loaded from operator-owned
//!   configuration. Everything it does not name is refused.
//!
//! A request passes [`Request::validate`], then [`Policy::authorize`], then
//! the [`Backend`], and every step is written to the [`AuditLog`] whether it
//! passed or not.
//!
//! [`Principal`]: principal::Principal
//! [`IdentityMap`]: principal::IdentityMap
//! [`Ownership`]: ownership::Ownership
//! [`Policy`]: policy::Policy
//! [`Policy::authorize`]: policy::Policy::authorize
//! [`Backend`]: backend::Backend
//! [`AuditLog`]: audit::AuditLog
//! [`Request::validate`]: request::Request::validate

pub mod action;
pub mod audit;
pub mod backend;
pub mod capacity;
pub mod client;
pub mod config;
pub mod executor;
pub mod grant;
pub mod id;
pub mod nas;
pub mod ownership;
pub mod policy;
pub mod principal;
pub mod refusal;
pub mod request;
pub mod state;
pub mod transport;

pub use action::{Action, ActionClass};
pub use executor::{Executor, Outcome, Response};
pub use id::{CanonicalId, ResourceKind, ResourceRef};
pub use principal::{Principal, PrincipalId, Role};
pub use refusal::{Refusal, RefusalCode};
pub use request::{Request, SCHEMA_VERSION};

mod unique_map;

#[cfg(test)]
mod tests;
