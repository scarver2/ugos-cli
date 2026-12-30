//! The fixed list of actions the guard knows.
//!
//! Nothing outside this enum can reach the NAS through the guard: there is no
//! passthrough variant, no raw API path and no free-form flag list. Each
//! variant carries typed parameters that reject unknown fields, so a hidden
//! `privileged: true` fails to parse instead of being ignored.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::id::{CanonicalId, ResourceKind};
use crate::refusal::{Refusal, RefusalCode};

/// How much an action changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionClass {
    /// Reads only.
    Read,
    /// Makes a new resource.
    Create,
    /// Changes the state of an existing resource without losing data.
    Operate,
    /// Loses data or removes a resource: revert, retire, remove.
    Destroy,
}

/// Parameters of [`Action::VmCreate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmCreate {
    /// The approved template to clone.
    pub template: CanonicalId,
}

/// Parameters of [`Action::VmStop`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmStop {
    /// Pull the plug instead of asking the guest to shut down.
    #[serde(default)]
    pub force: bool,
}

/// Parameters of [`Action::VmRevert`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmRevert {
    /// The snapshot to return to, by its UGOS name.
    pub snapshot: CanonicalId,
}

/// Parameters of [`Action::ComposeCreate`].
///
/// The request names a template and, for each port the template publishes,
/// the host port it wants from its own range. It never carries Compose YAML,
/// images, mounts or flags: the guard renders the project from the template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeCreate {
    /// The approved project template to instantiate.
    pub template: CanonicalId,
    /// Host port per published port name of the template. Every published
    /// port must be named, and nothing else may be.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ports: BTreeMap<CanonicalId, u16>,
}

/// Lines [`Action::ComposeLogs`] returns when the request names no number.
pub const DEFAULT_LOG_LINES: u32 = 200;
/// Most lines [`Action::ComposeLogs`] returns. A request for more is refused.
pub const MAX_LOG_LINES: u32 = 1000;

/// Parameters of [`Action::ComposeLogs`].
///
/// The request names a service of the project's template, never a container:
/// the guard takes the container from its own ownership record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeLogs {
    /// The service of the project's template to read.
    pub service: CanonicalId,
    /// How many lines to return from the end of what the guard captured of the
    /// log, 1 to [`MAX_LOG_LINES`]. Absent
    /// means [`DEFAULT_LOG_LINES`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<u32>,
}

impl ComposeLogs {
    /// The number of lines to return.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::InvalidRequest`] a number that is zero or
    /// above [`MAX_LOG_LINES`].
    pub fn line_limit(&self) -> Result<u32, Refusal> {
        match self.lines.unwrap_or(DEFAULT_LOG_LINES) {
            n @ 1..=MAX_LOG_LINES => Ok(n),
            _ => Err(Refusal::new(
                RefusalCode::InvalidRequest,
                format!("lines must be 1 to {MAX_LOG_LINES}"),
            )),
        }
    }
}

/// Parameters of [`Action::ComposeUpdate`].
///
/// The request names the approved revision to move to and nothing else. The
/// project keeps the host ports and volumes it was created with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeUpdate {
    /// The approved template revision to move the project to.
    pub template: CanonicalId,
}

/// Parameters of [`Action::InventoryList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryList {
    /// Which kind to list.
    pub kind: ResourceKind,
}

/// Every action, with its parameters.
///
/// The wire form is `{"action": "vm.start"}` for an action without
/// parameters and `{"action": "vm.stop", "params": {...}}` for one with them.
/// An action that has parameters needs `params`, even if only `{}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", content = "params", deny_unknown_fields)]
#[non_exhaustive]
pub enum Action {
    /// The caller's own managed resources of one kind.
    #[serde(rename = "inventory.list")]
    InventoryList(InventoryList),
    /// The read-only compatibility and access report.
    #[serde(rename = "diagnostics.run")]
    DiagnosticsRun,
    /// A capacity and telemetry snapshot.
    #[serde(rename = "telemetry.snapshot")]
    TelemetrySnapshot,

    /// Clone an approved template into a new disposable VM.
    #[serde(rename = "vm.create")]
    VmCreate(VmCreate),
    /// Power on.
    #[serde(rename = "vm.start")]
    VmStart,
    /// Shut down. Takes `params`, even if only `{}`.
    #[serde(rename = "vm.stop")]
    VmStop(VmStop),
    /// Take a snapshot.
    #[serde(rename = "vm.snapshot")]
    VmSnapshot,
    /// Return to a snapshot, losing what changed since.
    #[serde(rename = "vm.revert")]
    VmRevert(VmRevert),
    /// Shut down and delete the VM and its disks.
    #[serde(rename = "vm.retire")]
    VmRetire,

    /// Instantiate an approved Compose template.
    #[serde(rename = "compose.create")]
    ComposeCreate(ComposeCreate),
    /// Move the project to another approved template revision.
    #[serde(rename = "compose.update")]
    ComposeUpdate(ComposeUpdate),
    /// Start the project.
    #[serde(rename = "compose.start")]
    ComposeStart,
    /// Stop the project.
    #[serde(rename = "compose.stop")]
    ComposeStop,
    /// Restart the project. Always refused, because UGOS reports nothing that
    /// would show it happened.
    #[serde(rename = "compose.restart")]
    ComposeRestart,
    /// The project's state.
    #[serde(rename = "compose.status")]
    ComposeStatus,
    /// Lines from the end of the captured part of one service's log.
    #[serde(rename = "compose.logs")]
    ComposeLogs(ComposeLogs),
    /// Stop and remove the project, its containers and its volumes.
    #[serde(rename = "compose.remove")]
    ComposeRemove,
}

impl Action {
    /// The stable wire name, such as `vm.start`.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::InventoryList(_) => "inventory.list",
            Self::DiagnosticsRun => "diagnostics.run",
            Self::TelemetrySnapshot => "telemetry.snapshot",
            Self::VmCreate(_) => "vm.create",
            Self::VmStart => "vm.start",
            Self::VmStop(_) => "vm.stop",
            Self::VmSnapshot => "vm.snapshot",
            Self::VmRevert(_) => "vm.revert",
            Self::VmRetire => "vm.retire",
            Self::ComposeCreate(_) => "compose.create",
            Self::ComposeUpdate(_) => "compose.update",
            Self::ComposeStart => "compose.start",
            Self::ComposeStop => "compose.stop",
            Self::ComposeRestart => "compose.restart",
            Self::ComposeStatus => "compose.status",
            Self::ComposeLogs(_) => "compose.logs",
            Self::ComposeRemove => "compose.remove",
        }
    }

    /// How much the action changes.
    #[must_use]
    pub const fn class(&self) -> ActionClass {
        match self {
            Self::InventoryList(_)
            | Self::DiagnosticsRun
            | Self::TelemetrySnapshot
            | Self::ComposeStatus
            | Self::ComposeLogs(_) => ActionClass::Read,
            Self::VmCreate(_) | Self::ComposeCreate(_) => ActionClass::Create,
            Self::VmStart
            | Self::VmStop(_)
            | Self::VmSnapshot
            | Self::ComposeUpdate(_)
            | Self::ComposeStart
            | Self::ComposeStop
            | Self::ComposeRestart => ActionClass::Operate,
            Self::VmRevert(_) | Self::VmRetire | Self::ComposeRemove => ActionClass::Destroy,
        }
    }

    /// The only resource kind the action may name.
    #[must_use]
    pub const fn resource_kind(&self) -> ResourceKind {
        match self {
            Self::InventoryList(_) | Self::DiagnosticsRun | Self::TelemetrySnapshot => {
                ResourceKind::Host
            }
            Self::VmCreate(_)
            | Self::VmStart
            | Self::VmStop(_)
            | Self::VmSnapshot
            | Self::VmRevert(_)
            | Self::VmRetire => ResourceKind::Vm,
            Self::ComposeCreate(_)
            | Self::ComposeUpdate(_)
            | Self::ComposeStart
            | Self::ComposeStop
            | Self::ComposeRestart
            | Self::ComposeStatus
            | Self::ComposeLogs(_)
            | Self::ComposeRemove => ResourceKind::ComposeProject,
        }
    }

    /// Check the action against the resource kind it names.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::InvalidRequest`] when the kinds disagree.
    pub fn check_kind(&self, kind: ResourceKind) -> Result<(), Refusal> {
        if kind == self.resource_kind() {
            Ok(())
        } else {
            Err(Refusal::new(
                RefusalCode::InvalidRequest,
                format!("{} does not apply to that kind of resource", self.name()),
            ))
        }
    }
}
