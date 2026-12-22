//! Types for the read-only diagnostic report (`doctor`).
//!
//! The report is the same for the CLI and the MCP server: one JSON shape, one
//! set of words. A check that ran and found a problem is `fail`; a check that
//! could not run, because the account may not read something or an app is not
//! installed, is `unavailable`. The two are never folded together, because
//! the next step for each is different.

use serde::{Deserialize, Serialize};

/// What a check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The check ran and what it looked for is in order.
    Pass,
    /// The check ran and found something worth a look, not a fault.
    Warn,
    /// The check ran and found a fault.
    Fail,
    /// The check could not run: access was denied, an app is missing, or the
    /// UGOS API does not expose what it needs.
    Unavailable,
    /// The check ran, but what it saw does not settle the question.
    Unknown,
    /// The check does not apply to this NAS.
    NotApplicable,
}

impl Status {
    /// Every status, in the order a summary lists them.
    pub const ALL: [Self; 6] = [
        Self::Pass,
        Self::Warn,
        Self::Fail,
        Self::Unavailable,
        Self::Unknown,
        Self::NotApplicable,
    ];

    /// The word used in JSON and in tables, so both say the same.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// Where the knowledge behind a finding comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// Read from this NAS during this run.
    Observed,
    /// Expected from this project's own code, tests or validated devices, or
    /// from the UGOS web UI it was reconstructed from. Not seen on this NAS.
    SourceDerived,
    /// Reported by a third party and not validated by this project.
    CommunityClaim,
}

impl Evidence {
    /// The word used in JSON and in tables.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::SourceDerived => "source_derived",
            Self::CommunityClaim => "community_claim",
        }
    }
}

/// One check and what it found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable identifier, e.g. `kvm.app`.
    pub id: String,
    /// What the check found.
    pub status: Status,
    /// Where the knowledge comes from.
    pub evidence: Evidence,
    /// When the check ran, Unix seconds.
    pub observed_at: i64,
    /// What was seen, in a sentence.
    pub detail: String,
    /// The privilege or prerequisite the check lacked, when it could not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<String>,
    /// What a person may do next. Advice only: the report never acts on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

/// Whether an operation is known to work here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    /// Seen to work on this NAS.
    Supported,
    /// Seen not to be possible on this NAS, e.g. the app is not installed.
    Unsupported,
    /// Not established either way.
    Unknown,
}

impl Support {
    /// The word used in JSON and in tables.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

/// A capability and whether it is known to work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// Name, e.g. `kvm.read`.
    pub name: String,
    /// Whether it is known to work.
    pub support: Support,
    /// Where the knowledge comes from.
    pub evidence: Evidence,
    /// Why, in a sentence.
    pub basis: String,
    /// The least that is missing for it, when it is not supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerequisite: Option<String>,
}

/// The machine as UGOS describes it. No serial, host name or owner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    /// The client that made the report, e.g. `0.29.0`.
    pub client_version: String,
    /// Model, e.g. `DXP4800 Plus`. Empty when it could not be read.
    pub model: String,
    /// UGOS version.
    pub firmware: String,
    /// Whether the firmware is a beta build.
    pub beta: bool,
    /// CPU model.
    pub cpu: String,
    /// Instruction set, derived from the CPU model; `unknown` when it does not
    /// say.
    pub architecture: String,
    /// Installed memory in bytes, `0` when unknown.
    pub memory_bytes: i64,
}

/// One disk of a virtual machine, as metadata only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmDiskInventory {
    /// Device name, e.g. `vda`.
    pub dev: String,
    /// Bus, e.g. `virtio`.
    pub bus: String,
    /// Size in KiB.
    pub size_kib: i64,
    /// Format, from the file name: `qcow2`, `raw` or `unknown`.
    pub format: String,
    /// The KVM storage volume the file is on, empty when it is on none of
    /// them, or null when storage could not be read.
    pub volume: Option<String>,
}

/// A virtual machine, as the KVM app lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmInventory {
    /// The UUID UGOS names it by.
    pub id: String,
    /// Display name.
    pub name: String,
    /// `running`, `shutoff`, ...
    pub status: String,
    /// The KVM storage volume of the VM.
    pub storage: String,
    /// `uefi` or `bios`, empty when the detail could not be read.
    pub boot: String,
    /// Disks, empty when the detail could not be read.
    pub disks: Vec<VmDiskInventory>,
}

/// A source the checks rest on, pinned to a revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reference {
    /// What it is.
    pub name: String,
    /// Where it is.
    pub url: String,
    /// The commit the checks were written against.
    pub revision: String,
    /// What kind of knowledge it holds.
    pub evidence: Evidence,
}

/// How many findings have each status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// `pass`.
    pub pass: usize,
    /// `warn`.
    pub warn: usize,
    /// `fail`.
    pub fail: usize,
    /// `unavailable`.
    pub unavailable: usize,
    /// `unknown`.
    pub unknown: usize,
    /// `not_applicable`.
    pub not_applicable: usize,
}

impl Summary {
    /// Count the findings.
    #[must_use]
    pub fn of(findings: &[Finding]) -> Self {
        let mut out = Self::default();
        for f in findings {
            let slot = match f.status {
                Status::Pass => &mut out.pass,
                Status::Warn => &mut out.warn,
                Status::Fail => &mut out.fail,
                Status::Unavailable => &mut out.unavailable,
                Status::Unknown => &mut out.unknown,
                Status::NotApplicable => &mut out.not_applicable,
            };
            *slot += 1;
        }
        out
    }
}

/// The whole report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Version of this shape. Changes only when a field changes meaning.
    pub schema: u32,
    /// When the report was made, Unix seconds.
    pub observed_at: i64,
    /// The machine.
    pub inventory: Inventory,
    /// What is known to work.
    pub capabilities: Vec<Capability>,
    /// Virtual machines, metadata only.
    pub vms: Vec<VmInventory>,
    /// Number of listed VMs omitted by the detail limit.
    #[serde(default)]
    pub omitted_vms: usize,
    /// The checks.
    pub findings: Vec<Finding>,
    /// Counts per status.
    pub summary: Summary,
    /// Sources the checks rest on.
    pub references: Vec<Reference>,
}

/// The paths OpenSSH checks before it accepts a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshPath {
    /// The home folder of the account.
    Home,
    /// `~/.ssh`.
    SshDir,
    /// `~/.ssh/authorized_keys`.
    AuthorizedKeys,
}

impl SshPath {
    /// The word used in JSON and in tables.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Home => "home",
            Self::SshDir => "ssh_dir",
            Self::AuthorizedKeys => "authorized_keys",
        }
    }
}

/// File metadata for the SSH permission check. Never the content of a file
/// and never a path: only which of the three it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathMeta {
    /// Which path.
    pub role: SshPath,
    /// Permission bits, e.g. `0o700`.
    pub mode: u32,
    /// Whether the account the keys are for owns it.
    pub owned_by_account: bool,
    /// Whether root owns the path.
    #[serde(default)]
    pub owned_by_root: bool,
}
