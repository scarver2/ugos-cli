//! Canonical resource identifiers.
//!
//! An identifier is checked once, here, and carried as a [`CanonicalId`] from
//! then on, so no later step sees a path, a glob or a second spelling of the
//! same thing. The rules are deliberately narrower than what UGOS accepts:
//! a name the guard cannot reason about is refused rather than normalised.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::refusal::{Refusal, RefusalCode};

/// Longest identifier the guard accepts.
pub const MAX_ID_LEN: usize = 128;

/// An identifier that passed [`CanonicalId::parse`].
///
/// ASCII letters, digits, `-`, `_` and `.`, starting with a letter or digit,
/// at most [`MAX_ID_LEN`] bytes, and never `..` anywhere. No slashes, no
/// whitespace, no Unicode look-alikes, no case folding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CanonicalId(String);

impl CanonicalId {
    /// Check `raw` and wrap it.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::InvalidRequest`] when `raw` breaks a rule.
    pub fn parse(raw: &str) -> Result<Self, Refusal> {
        let bad =
            |why: &str| Refusal::new(RefusalCode::InvalidRequest, format!("identifier {why}"));
        if raw.is_empty() {
            return Err(bad("is empty"));
        }
        if raw.len() > MAX_ID_LEN {
            return Err(bad("is too long"));
        }
        if !raw.as_bytes()[0].is_ascii_alphanumeric() {
            return Err(bad("must start with a letter or digit"));
        }
        if raw.contains("..") {
            return Err(bad("must not contain `..`"));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(bad("may only hold ASCII letters, digits, `-`, `_` and `.`"));
        }
        Ok(Self(raw.to_owned()))
    }

    /// The identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CanonicalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CanonicalId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// What sort of thing a resource is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    /// The NAS as a whole, for reads that concern no single resource.
    Host,
    /// A KVM virtual machine, by its UGOS internal name.
    Vm,
    /// A snapshot of a virtual machine.
    VmSnapshot,
    /// An approved VM template.
    VmTemplate,
    /// A Docker Compose project.
    ComposeProject,
    /// A Docker container.
    Container,
}

/// One resource: its kind and canonical id.
///
/// Unknown fields are rejected, so an `owner` beside the id fails to parse
/// instead of being silently dropped.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRef {
    /// The kind.
    pub kind: ResourceKind,
    /// The id, unique within the kind.
    pub id: CanonicalId,
}

impl ResourceRef {
    /// A reference to `id` of `kind`.
    #[must_use]
    pub const fn new(kind: ResourceKind, id: CanonicalId) -> Self {
        Self { kind, id }
    }
}

impl fmt::Display for ResourceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = serde_json::to_value(self.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        write!(f, "{kind}:{}", self.id)
    }
}
