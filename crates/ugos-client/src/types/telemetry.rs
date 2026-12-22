//! The capacity snapshot: what the NAS can still take, with where each figure
//! came from, how old it is and what kind of figure it is.
//!
//! The endpoint types in [`crate::types::system`], [`crate::types::kvm`] and
//! [`crate::types::docker`] default every missing field to zero, which is right
//! for listing and wrong for capacity: a zero there is indistinguishable from a
//! figure UGOS did not send. Here a figure that is not known has no value and
//! says why, a stopped guest is told apart from a failed request, and memory a
//! guest was given is never passed off as memory it uses.
//!
//! The schema carries resource ids and measurements only. Command lines, serial
//! numbers, mount paths, device paths and addresses are left out on purpose.
//! `docs/telemetry.md` describes the contract and what UGOS does not provide.

use serde::Serialize;
use serde_json::Number;

/// Version of the JSON shape. Raised when a field changes meaning or goes away;
/// adding a field does not raise it.
pub const SCHEMA_VERSION: u32 = 1;

/// Seconds after which a time-stamped sample counts as stale, by default.
///
/// Generous on purpose: the age is the client's clock minus the NAS's, so it
/// includes any skew between the two.
pub const DEFAULT_STALE_AFTER: u64 = 120;

/// Whether a figure, or a whole provider, could be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    /// Read, and fresh as far as can be told.
    Ok,
    /// Read, but the sample is older than the threshold. The value is kept so
    /// the reader can judge, but it is not a current reading.
    Stale,
    /// The provider answered, but has no figure for this: the guest or
    /// container is not running, or UGOS sent nothing usable.
    Unavailable,
    /// The account may not read it (UGOS code 1008, or the session was refused).
    Denied,
    /// Not on this NAS: the app is not installed, or the firmware does not
    /// report the field.
    Unsupported,
    /// The request failed, or the answer was not the expected shape.
    Error,
}

/// What a figure measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementKind {
    /// Measured use.
    Actual,
    /// What was given to a guest. Not use, and not free capacity.
    Assigned,
    /// A setting, such as an alert threshold.
    Configured,
    /// Computed here from other figures of this snapshot.
    Derived,
}

/// Unit of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    /// Bytes. UGOS reports some memory in KiB; it is converted.
    Bytes,
    /// Percent, 0 to 100 unless the basis says otherwise.
    Percent,
}

/// What 100 percent of a CPU figure means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CpuBasis {
    /// 100 is every core of the host busy.
    WholeHost,
    /// UGOS does not say, and it has not been verified. It may be relative to
    /// the guest's own CPUs, or a sum across cores that exceeds 100.
    Unverified,
}

/// The UGOS endpoint a figure was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Provider {
    /// Task manager: host CPU and memory, time-stamped.
    #[serde(rename = "taskmgr/stat/overview")]
    TaskManager,
    /// KVM app: host memory and every VM.
    #[serde(rename = "kvm/manager/ShowOverview")]
    KvmOverview,
    /// Storage Manager: pools.
    #[serde(rename = "storage/pool/list")]
    StoragePools,
    /// Storage Manager: volumes.
    #[serde(rename = "storage/volume/list")]
    StorageVolumes,
    /// Docker app: containers and their state.
    #[serde(rename = "docker/container/ContainerListV2")]
    DockerContainers,
    /// Docker app: live figures per container.
    #[serde(rename = "docker/container/ShowContainerDetailListV2")]
    DockerContainerStats,
}

impl Provider {
    /// Every provider, in the order they are read.
    pub const ALL: [Self; 6] = [
        Self::TaskManager,
        Self::KvmOverview,
        Self::StoragePools,
        Self::StorageVolumes,
        Self::DockerContainers,
        Self::DockerContainerStats,
    ];

    /// The endpoint path below `/ugreen/v1/`.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::TaskManager => "taskmgr/stat/overview",
            Self::KvmOverview => "kvm/manager/ShowOverview",
            Self::StoragePools => "storage/pool/list",
            Self::StorageVolumes => "storage/volume/list",
            Self::DockerContainers => "docker/container/ContainerListV2",
            Self::DockerContainerStats => "docker/container/ShowContainerDetailListV2",
        }
    }
}

/// One figure, with its provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Measurement {
    /// The value, `null` unless `availability` is `ok` or `stale`. Never a
    /// stand-in zero.
    pub value: Option<Number>,
    /// Unit of `value`.
    pub unit: Unit,
    /// What the value measures.
    pub kind: MeasurementKind,
    /// For CPU figures, what 100 percent means.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_basis: Option<CpuBasis>,
    /// Where it was read, or for a derived figure where its inputs were read.
    pub provider: Provider,
    /// Whether it could be read.
    pub availability: Availability,
    /// When UGOS took the sample, Unix seconds. `null` when UGOS does not
    /// stamp it; the figure is then as of the provider's `observed_at`.
    pub sampled_at: Option<i64>,
    /// `observed_at` of the provider minus `sampled_at`, in seconds.
    pub age_seconds: Option<i64>,
    /// Why the value is missing, or what to keep in mind about it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl Measurement {
    /// A figure that was read.
    #[must_use]
    pub const fn known(
        value: Number,
        unit: Unit,
        kind: MeasurementKind,
        provider: Provider,
    ) -> Self {
        Self {
            value: Some(value),
            unit,
            kind,
            cpu_basis: None,
            provider,
            availability: Availability::Ok,
            sampled_at: None,
            age_seconds: None,
            note: None,
        }
    }

    /// A figure that is not known, and why.
    #[must_use]
    pub fn unknown(
        unit: Unit,
        kind: MeasurementKind,
        provider: Provider,
        availability: Availability,
        note: impl Into<String>,
    ) -> Self {
        Self {
            value: None,
            unit,
            kind,
            cpu_basis: None,
            provider,
            availability,
            sampled_at: None,
            age_seconds: None,
            note: Some(note.into()),
        }
    }

    /// The value, only when it is current.
    #[must_use]
    pub const fn current(&self) -> Option<&Number> {
        match self.availability {
            Availability::Ok => self.value.as_ref(),
            _ => None,
        }
    }
}

/// How the host stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostCapacity {
    /// CPU in use, across the whole host.
    pub cpu_used: Measurement,
    /// Memory in use, in percent.
    pub memory_used_percent: Measurement,
    /// Installed memory.
    pub memory_total: Measurement,
    /// Memory in use, as UGOS counts it.
    pub memory_used: Measurement,
    /// Memory held by VMs.
    pub memory_used_by_vms: Measurement,
    /// Total minus used. Only computed from two current figures.
    pub memory_available: Measurement,
}

/// A storage pool. Keyed by its name, such as `pool1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PoolCapacity {
    /// The pool's name, the id UGOS uses for it.
    pub id: String,
    /// UGOS status code, `0` when healthy. `null` when not reported.
    pub status_code: Option<i64>,
    /// Capacity.
    pub total: Measurement,
    /// In use.
    pub used: Measurement,
    /// Free.
    pub free: Measurement,
    /// Used divided by total.
    pub used_percent: Measurement,
}

/// A volume. Keyed by its name, such as `volume1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VolumeCapacity {
    /// The volume's name, the id UGOS uses for it.
    pub id: String,
    /// The pool it lives on.
    pub pool: Option<String>,
    /// Capacity.
    pub total: Measurement,
    /// Available to write.
    pub available: Measurement,
    /// Available divided by total.
    pub free_percent: Measurement,
    /// Free percentage below which UGOS warns, as configured.
    pub alert_percent: Measurement,
    /// Whether `free_percent` is below `alert_percent`. `null` when either is
    /// not current or no alert is set.
    pub low_space: Option<bool>,
}

/// Run state of a VM or container. Serialised as one string: `running`,
/// `stopped`, `unknown`, or the state UGOS named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunState {
    /// Running: usage figures apply.
    Running,
    /// Shut off or exited: no usage to measure. Not a failed reading.
    Stopped,
    /// Some other state UGOS named, such as `paused` or `restarting`.
    Other(String),
    /// UGOS sent no state.
    Unknown,
}

impl RunState {
    /// The state as it is serialised.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Other(state) => state,
            Self::Unknown => "unknown",
        }
    }
}

impl Serialize for RunState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// A virtual machine. Keyed by its UUID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VmTelemetry {
    /// The VM's UUID, the id UGOS uses for it.
    pub id: String,
    /// Display name. For people only: not unique, and no evidence of anything.
    pub display_name: String,
    /// Run state.
    pub state: RunState,
    /// CPU as the guest sees it.
    pub guest_cpu: Measurement,
    /// CPU the VM costs the host.
    pub host_cpu: Measurement,
    /// Memory the guest uses. When UGOS reports exactly the assigned amount,
    /// the kind is `assigned`, because that is likely what it is.
    pub guest_memory_used: Measurement,
    /// Memory assigned to the guest.
    pub guest_memory_assigned: Measurement,
    /// Memory the VM holds on the host.
    pub host_memory_used: Measurement,
}

/// A container. Keyed by its id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContainerTelemetry {
    /// The container id.
    pub id: String,
    /// Container name. For people only.
    pub display_name: String,
    /// Run state.
    pub state: RunState,
    /// CPU in use.
    pub cpu: Measurement,
    /// Memory in use.
    pub memory_used: Measurement,
}

/// Whether one provider could be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderHealth {
    /// The endpoint.
    pub provider: Provider,
    /// Whether it answered with something usable.
    pub availability: Availability,
    /// When the answer arrived, Unix seconds by the client's clock.
    pub observed_at: i64,
    /// How many records it returned, where it returns a list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<usize>,
    /// What went wrong, without addresses or tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Everything the snapshot read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapacitySnapshot {
    /// [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// When collection finished, Unix seconds by the client's clock.
    pub collected_at: i64,
    /// The stale threshold used, in seconds.
    pub stale_after_seconds: u64,
    /// The host.
    pub host: HostCapacity,
    /// Storage pools.
    pub pools: Vec<PoolCapacity>,
    /// Volumes.
    pub volumes: Vec<VolumeCapacity>,
    /// Virtual machines. Empty when the KVM app could not be read; see `providers`.
    pub vms: Vec<VmTelemetry>,
    /// Containers. Empty when the Docker app could not be read; see `providers`.
    pub containers: Vec<ContainerTelemetry>,
    /// One entry per endpoint read, so a short list is never mistaken for a
    /// complete one.
    pub providers: Vec<ProviderHealth>,
}
