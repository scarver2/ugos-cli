//! The requester's half of the contract: build a [`Request`], read a
//! [`Response`].
//!
//! The CLI and the MCP server both go through this module, so the same
//! logical operation becomes the same request whichever front end produced
//! it. Nothing here decides anything. A front end only types its input: an id
//! that is not a [`CanonicalId`] is refused before it is sent, and an action
//! can only be one of the [`Action`] variants. Whether the request is allowed
//! is the guard's question alone.
//!
//! The module does no I/O apart from asking the operating system for random
//! bytes for the request id. Sending is [`crate::transport`]'s job.

use std::fmt::Write as _;

use crate::action::Action;
use crate::executor::{Outcome, Response};
use crate::id::{CanonicalId, ResourceKind, ResourceRef};
use crate::refusal::{Refusal, RefusalCode};
use crate::request::{Request, SCHEMA_VERSION};

/// The id that host-wide reads name, by convention.
///
/// The guard does not look at it: a read of the host is decided by the
/// action alone. Using one fixed spelling keeps receipts comparable.
pub const HOST_ID: &str = "host";

/// Longest grant the front ends forward. A real grant is far shorter; the
/// bound only keeps a runaway value off the wire.
pub const MAX_GRANT_LEN: usize = 4096;

/// Exit status of a front end whose request was done.
pub const EXIT_OK: i32 = 0;
/// Exit status of a front end whose request the guard refused.
pub const EXIT_REFUSED: i32 = 3;
/// Exit status of a front end whose request was allowed but failed.
pub const EXIT_FAILED: i32 = 4;

/// Why a request could not be built.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// An input broke a rule of the schema. Carries the same code the guard
    /// would have refused with.
    #[error("{0}")]
    Invalid(#[from] Refusal),
    /// The operating system had no random bytes for the request id.
    #[error("no random request id available: {0}")]
    Random(String),
}

/// One logical operation, typed: an action on a resource.
///
/// The front ends produce this from their own input and nothing else, which
/// is what makes their requests identical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    /// What the action applies to.
    pub resource: ResourceRef,
    /// The action and its parameters.
    pub op: Action,
}

impl Operation {
    /// A host-wide action: inventory, diagnostics or telemetry.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::InvalidRequest`] for an action that is not
    /// host-wide.
    pub fn host(op: Action) -> Result<Self, Refusal> {
        let id = CanonicalId::parse(HOST_ID)?;
        Self::new(ResourceRef::new(ResourceKind::Host, id), op)
    }

    /// An action on the resource `id` of `kind`, with `id` checked here.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::InvalidRequest`] for an id that is not
    /// canonical or an action that does not apply to `kind`.
    pub fn on(kind: ResourceKind, id: &str, op: Action) -> Result<Self, Refusal> {
        Self::new(ResourceRef::new(kind, CanonicalId::parse(id)?), op)
    }

    /// An action on an already checked resource.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::InvalidRequest`] when the action does not
    /// apply to the resource's kind.
    pub fn new(resource: ResourceRef, op: Action) -> Result<Self, Refusal> {
        op.check_kind(resource.kind)?;
        Ok(Self { resource, op })
    }

    /// The request for this operation, with a fresh request id.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Invalid`] for a malformed grant and
    /// [`BuildError::Random`] when no request id could be drawn.
    pub fn into_request(self, grant: Option<&str>) -> Result<Request, BuildError> {
        let request_id = fresh_request_id()?;
        self.into_request_with_id(request_id, grant)
    }

    /// The request for this operation with a given request id. For a caller
    /// that keeps its own ids, and for tests.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Invalid`] for a malformed grant.
    pub fn into_request_with_id(
        self,
        request_id: CanonicalId,
        grant: Option<&str>,
    ) -> Result<Request, BuildError> {
        let grant = grant.map(check_grant).transpose()?;
        let request = Request {
            schema: SCHEMA_VERSION,
            request_id,
            resource: self.resource,
            op: self.op,
            grant,
        };
        request.validate()?;
        Ok(request)
    }
}

/// Check a grant's shape before it is forwarded. Its meaning is the guard's
/// to verify; this only keeps whitespace, control characters and oversized
/// values off the wire.
///
/// # Errors
///
/// Refuses with [`RefusalCode::InvalidRequest`] for an empty, oversized or
/// non-printable grant.
pub fn check_grant(grant: &str) -> Result<String, Refusal> {
    let bad = |why: &str| Refusal::new(RefusalCode::InvalidRequest, format!("grant {why}"));
    if grant.is_empty() {
        return Err(bad("is empty"));
    }
    if grant.len() > MAX_GRANT_LEN {
        return Err(bad("is too long"));
    }
    if !grant.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad("may only hold printable ASCII without spaces"));
    }
    Ok(grant.to_owned())
}

/// A fresh random UUID v4, as a request id.
///
/// # Errors
///
/// Returns [`BuildError::Random`] when the operating system's generator
/// fails.
pub fn fresh_request_id() -> Result<CanonicalId, BuildError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| BuildError::Random(e.to_string()))?;
    Ok(CanonicalId::parse(&uuid_v4(bytes))?)
}

/// Format 16 random bytes as a version 4, variant 1 UUID.
#[must_use]
pub fn uuid_v4(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// The request as the one line of JSON the guard reads.
///
/// # Errors
///
/// Returns the serializer's error, which a well-formed request never causes.
pub fn to_json(request: &Request) -> Result<String, serde_json::Error> {
    serde_json::to_string(request)
}

/// Parse the guard's answer.
///
/// # Errors
///
/// Returns the parser's error for anything that is not a response.
pub fn parse_response(text: &str) -> Result<Response, serde_json::Error> {
    serde_json::from_str(text.trim())
}

/// The exit status a front end reports for `response`.
#[must_use]
pub const fn exit_code(response: &Response) -> i32 {
    match response.outcome {
        Outcome::Ok { .. } => EXIT_OK,
        Outcome::Refused { .. } => EXIT_REFUSED,
        Outcome::Failed { .. } => EXIT_FAILED,
    }
}

/// The refusal code's wire name, such as `role_insufficient`.
#[must_use]
pub fn code_name(code: RefusalCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// A short human-readable account of `response`.
///
/// The refusal code is shown verbatim, so a person and a script see the
/// same word.
#[must_use]
pub fn render(response: &Response) -> String {
    let mut out = String::new();
    match &response.outcome {
        Outcome::Ok { result } => {
            let body = serde_json::to_string_pretty(result).unwrap_or_default();
            let _ = writeln!(out, "ok: request {}", response.request_id);
            let _ = writeln!(out, "{body}");
        }
        Outcome::Refused { refusal } => {
            let _ = writeln!(
                out,
                "refused ({}): {}",
                code_name(refusal.code),
                refusal.message
            );
            let _ = writeln!(out, "request: {}", response.request_id);
        }
        Outcome::Failed { refusal } => {
            let _ = writeln!(
                out,
                "failed ({}): {}",
                code_name(refusal.code),
                refusal.message
            );
            let _ = writeln!(out, "request: {}", response.request_id);
        }
    }
    if let Some(receipt) = &response.receipt {
        let _ = writeln!(out, "receipt: {receipt}");
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use serde_json::json;

    use super::*;
    use crate::action::{InventoryList, VmStop};

    #[test]
    fn request_ids_are_fresh_version_4_uuids() {
        let a = fresh_request_id().unwrap();
        let b = fresh_request_id().unwrap();
        assert_ne!(a, b);
        let text = a.as_str();
        assert_eq!(text.len(), 36);
        assert_eq!(&text[14..15], "4");
        assert!(matches!(&text[19..20], "8" | "9" | "a" | "b"));
        assert_eq!(uuid_v4([0xff; 16]), "ffffffff-ffff-4fff-bfff-ffffffffffff");
    }

    #[test]
    fn ids_are_checked_before_anything_is_sent() {
        for bad in [
            "",
            "../etc",
            "a/b",
            "a b",
            "-flag",
            "--force",
            "a..b",
            "vm\u{ff11}",
            "x;rm",
        ] {
            let err = Operation::on(ResourceKind::Vm, bad, Action::VmStart).unwrap_err();
            assert_eq!(err.code, RefusalCode::InvalidRequest, "{bad:?}");
        }
    }

    #[test]
    fn an_action_must_fit_the_kind() {
        let err = Operation::on(ResourceKind::ComposeProject, "a", Action::VmStart).unwrap_err();
        assert_eq!(err.code, RefusalCode::InvalidRequest);
        let err = Operation::host(Action::VmStart).unwrap_err();
        assert_eq!(err.code, RefusalCode::InvalidRequest);
    }

    #[test]
    fn the_wire_form_is_the_schema() {
        let op = Operation::on(
            ResourceKind::Vm,
            "dev-1",
            Action::VmStop(VmStop { force: true }),
        )
        .unwrap();
        let request = op
            .into_request_with_id(CanonicalId::parse("r1").unwrap(), None)
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&to_json(&request).unwrap()).unwrap();
        assert_eq!(
            value,
            json!({
                "schema": 1,
                "request_id": "r1",
                "resource": {"kind": "vm", "id": "dev-1"},
                "op": {"action": "vm.stop", "params": {"force": true}}
            })
        );
        let inventory = Operation::host(Action::InventoryList(InventoryList {
            kind: ResourceKind::ComposeProject,
        }))
        .unwrap()
        .into_request_with_id(CanonicalId::parse("r2").unwrap(), Some("g.1"))
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&to_json(&inventory).unwrap()).unwrap();
        assert_eq!(value["resource"], json!({"kind": "host", "id": "host"}));
        assert_eq!(value["grant"], json!("g.1"));
        // What the builder makes, the guard's own parser accepts.
        assert_eq!(
            Request::from_json(&to_json(&inventory).unwrap()).unwrap(),
            inventory
        );
    }

    #[test]
    fn grants_are_shape_checked_only() {
        assert!(check_grant("abc.DEF-123_=").is_ok());
        for bad in ["", "a b", "a\nb", "a\u{7f}"] {
            assert!(check_grant(bad).is_err(), "{bad:?}");
        }
        assert!(check_grant(&"a".repeat(MAX_GRANT_LEN + 1)).is_err());
    }

    #[test]
    fn refusals_render_their_code_verbatim_and_exit_non_zero() {
        let refused = parse_response(
            r#"{"schema":1,"request_id":"r1","status":"refused",
                "refusal":{"code":"foreign_resource","message":"the resource belongs to another principal"},
                "receipt":"abc"}"#,
        )
        .unwrap();
        let text = render(&refused);
        assert!(text.starts_with("refused (foreign_resource): the resource belongs"));
        assert!(text.contains("receipt: abc"));
        assert_eq!(exit_code(&refused), EXIT_REFUSED);

        let failed = parse_response(
            r#"{"schema":1,"request_id":"r1","status":"failed",
                "refusal":{"code":"backend_error","message":"nas said no"},"receipt":null}"#,
        )
        .unwrap();
        assert!(render(&failed).starts_with("failed (backend_error)"));
        assert_eq!(exit_code(&failed), EXIT_FAILED);

        let ok = parse_response(
            r#"{"schema":1,"request_id":"r1","status":"ok","result":{"a":1},"receipt":"h"}"#,
        )
        .unwrap();
        assert!(render(&ok).contains("\"a\": 1"));
        assert_eq!(exit_code(&ok), EXIT_OK);

        assert!(parse_response("not json").is_err());
    }
}
