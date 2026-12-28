//! The versioned request a client sends.

use serde::{Deserialize, Serialize};

use crate::action::Action;
use crate::id::{CanonicalId, ResourceRef};
use crate::refusal::{Refusal, RefusalCode};

/// The schema version this guard speaks.
///
/// A request naming any other version is refused, not guessed at. A change
/// that a version-1 client could misread gets a new number.
pub const SCHEMA_VERSION: u32 = 1;

/// One request: one action on one resource.
///
/// Unknown top-level fields are rejected, so a request cannot smuggle a
/// `principal`, an `owner` or a `force_all` past the parser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Must equal [`SCHEMA_VERSION`].
    pub schema: u32,
    /// Chosen by the client, unique per request, for example a UUID. A
    /// second request with the same id is refused as a replay.
    pub request_id: CanonicalId,
    /// What the action applies to.
    pub resource: ResourceRef,
    /// The action and its parameters.
    pub op: Action,
    /// A short-lived owner grant, for actions the policy reserves for one.
    /// Opaque here; checked by the grant verifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
}

impl Request {
    /// Parse and check a request from JSON.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::InvalidRequest`] for anything that does not
    /// parse or fails [`Request::validate`]. Parser details may contain request secrets.
    pub fn from_json(text: &str) -> Result<Self, Refusal> {
        let request: Self = serde_json::from_str(text).map_err(|e| {
            Refusal::new(
                RefusalCode::InvalidRequest,
                format!(
                    "invalid request at line {}, column {}",
                    e.line(),
                    e.column()
                ),
            )
        })?;
        request.validate()?;
        Ok(request)
    }

    /// Check what parsing alone cannot.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::InvalidRequest`] for a schema version other
    /// than [`SCHEMA_VERSION`], an action that does not fit the resource kind
    /// or a number of log lines out of range.
    pub fn validate(&self) -> Result<(), Refusal> {
        if self.schema != SCHEMA_VERSION {
            return Err(Refusal::new(
                RefusalCode::InvalidRequest,
                format!("schema version {} is not supported", self.schema),
            ));
        }
        if let Action::ComposeLogs(p) = &self.op {
            let _ = p.line_limit()?;
        }
        self.op.check_kind(self.resource.kind)
    }
}
