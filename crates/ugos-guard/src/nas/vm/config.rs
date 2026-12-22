//! What the operator approves: templates, quotas and naming.
//!
//! Everything a new VM is made of comes from here. A request names a template
//! and nothing else, so the shape of every guest the guard can create is
//! fixed by whoever writes this file, not by whoever sends requests.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::id::CanonicalId;
use crate::principal::PrincipalId;
use crate::refusal::{Refusal, RefusalCode};

/// Prefix of the UGOS display name of every VM the guard creates, unless the
/// operator sets another.
pub const DEFAULT_NAME_PREFIX: &str = "guard-";

/// Longest name prefix accepted. The display name is the prefix followed by
/// the canonical id, and UGOS's own limit on display names is not known, so
/// the prefix is kept short.
pub const MAX_NAME_PREFIX_LEN: usize = 32;

/// Snapshots a guard-made VM may hold, unless the operator sets another.
pub const DEFAULT_MAX_SNAPSHOTS: u32 = 3;

/// Operator configuration for VM actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmConfig {
    /// Whether these actions are offered at all. Off unless set.
    #[serde(default)]
    pub enabled: bool,
    /// Put in front of the canonical id to form the UGOS display name, so a
    /// person looking at the web UI can tell guard-made VMs apart. It makes
    /// them recognisable, not managed: ownership is only the guard's record.
    #[serde(default = "default_prefix")]
    pub name_prefix: String,
    /// The architecture the NAS's KVM runs guests natively for. A template
    /// for any other architecture is refused; the guard does not assume
    /// emulation is available or acceptable.
    #[serde(default)]
    pub host_arch: GuestArch,
    /// Approved templates by canonical id. A request may name only these.
    #[serde(default)]
    pub templates: BTreeMap<CanonicalId, VmTemplate>,
    /// Limits per principal. A principal with no entry may create nothing.
    #[serde(default)]
    pub quotas: BTreeMap<PrincipalId, VmQuota>,
    /// Snapshots each guard-made VM may hold, counting the one a revert
    /// takes of the current state.
    #[serde(default = "default_max_snapshots")]
    pub max_snapshots_per_vm: u32,
    /// Take a snapshot of the current state before every revert, so a revert
    /// can itself be undone. On unless turned off.
    #[serde(default = "default_true")]
    pub revert_snapshot_first: bool,
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name_prefix: default_prefix(),
            host_arch: GuestArch::default(),
            templates: BTreeMap::new(),
            quotas: BTreeMap::new(),
            max_snapshots_per_vm: DEFAULT_MAX_SNAPSHOTS,
            revert_snapshot_first: true,
        }
    }
}

fn default_prefix() -> String {
    DEFAULT_NAME_PREFIX.to_owned()
}

const fn default_max_snapshots() -> u32 {
    DEFAULT_MAX_SNAPSHOTS
}

const fn default_true() -> bool {
    true
}

/// A guest CPU architecture.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestArch {
    /// 64-bit x86, what UGREEN's KVM runs natively today.
    #[default]
    X86_64,
    /// 64-bit Arm.
    Aarch64,
}

/// One approved template: everything a VM made from it will be.
///
/// There is deliberately no field for USB or PCI passthrough, shared host
/// directories, extra disks, a CPU mode or autostart: a guard-made VM never
/// has them, and an attempt to configure one fails to parse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmTemplate {
    /// Where the guest comes from.
    pub source: TemplateSource,
    /// The guest's architecture, as declared by whoever approved the
    /// template. Must equal [`VmConfig::host_arch`].
    pub arch: GuestArch,
    /// The guest OS family, which UGOS uses to pick device defaults.
    pub system_type: SystemType,
    /// Firmware.
    #[serde(default)]
    pub boot: BootType,
    /// Virtual CPUs.
    pub vcpus: u32,
    /// Memory in MiB.
    pub memory_mib: u64,
    /// Size of the one system disk, in GiB.
    pub disk_gib: u64,
    /// Bus of the system disk.
    #[serde(default)]
    pub disk_bus: DiskBus,
    /// The one UGOS virtual network the guest is attached to, by its
    /// network name (for example `vnet-bridge0`). It must exist and be valid
    /// on the NAS at create time.
    pub network: CanonicalId,
    /// Model of the one network card.
    #[serde(default)]
    pub nic: NicModel,
    /// The UGOS storage volume the guest's disk is created on, by name.
    pub storage: CanonicalId,
    /// QEMU keymap for the console. UGOS accepts a plain `en` and then fails
    /// every power-on, so the value is checked.
    #[serde(default = "default_keyboard")]
    pub keyboard: String,
    /// Where the template came from and who approved it, in a sentence. Kept
    /// in every create result so the receipt says what was instantiated.
    pub provenance: String,
}

fn default_keyboard() -> String {
    "en-us".to_owned()
}

/// Where a template's guest comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TemplateSource {
    /// A blank system disk with an image already registered in the UGOS
    /// image list attached as a CD-ROM, by its image name. The file path is
    /// read from the NAS's own listing at create time, never from
    /// configuration or the request, and the image must be fully uploaded.
    Image(CanonicalId),
}

/// Guest OS family, as UGOS names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemType {
    /// Linux.
    Linux,
    /// Windows.
    Windows,
    /// Anything else.
    Other,
}

impl SystemType {
    /// The value UGOS expects.
    #[must_use]
    pub const fn as_ugos(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Other => "other",
        }
    }
}

/// Guest firmware.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootType {
    /// UEFI.
    #[default]
    Uefi,
    /// Legacy BIOS.
    Bios,
}

impl BootType {
    /// The value UGOS expects.
    #[must_use]
    pub const fn as_ugos(self) -> &'static str {
        match self {
            Self::Uefi => "uefi",
            Self::Bios => "bios",
        }
    }
}

/// Disk buses the web UI offers and the client has seen work.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskBus {
    /// Paravirtual, the Linux default.
    #[default]
    Virtio,
    /// Emulated IDE, the Windows default.
    Ide,
}

impl DiskBus {
    /// The value UGOS expects.
    #[must_use]
    pub const fn as_ugos(self) -> &'static str {
        match self {
            Self::Virtio => "virtio",
            Self::Ide => "ide",
        }
    }
}

/// Network card models the web UI offers and the client has seen work.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NicModel {
    /// Paravirtual.
    #[default]
    Virtio,
    /// Emulated Intel e1000e.
    E1000e,
}

impl NicModel {
    /// The value UGOS expects.
    #[must_use]
    pub const fn as_ugos(self) -> &'static str {
        match self {
            Self::Virtio => "virtio",
            Self::E1000e => "e1000e",
        }
    }
}

/// What one principal's guard-made VMs may add up to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmQuota {
    /// VMs at once.
    pub max_vms: u32,
    /// Virtual CPUs across them.
    pub max_vcpus: u32,
    /// Memory across them, in MiB.
    pub max_memory_mib: u64,
    /// Disk across them, in GiB.
    pub max_disk_gib: u64,
}

fn invalid(why: impl Into<String>) -> Refusal {
    Refusal::new(
        RefusalCode::BackendError,
        format!("the VM configuration is invalid: {}", why.into()),
    )
}

impl VmConfig {
    /// The UGOS display name of the VM with canonical id `id`.
    #[must_use]
    pub fn display_name(&self, id: &CanonicalId) -> String {
        format!("{}{id}", self.name_prefix)
    }

    /// Check what parsing alone cannot. The guard calls this before every
    /// VM action, so a bad file refuses everything instead of half-working.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::BackendError`], since the fault is the
    /// operator's and not the caller's, naming the first problem found.
    pub fn validate(&self) -> Result<(), Refusal> {
        let prefix = &self.name_prefix;
        if prefix.is_empty() || prefix.len() > MAX_NAME_PREFIX_LEN {
            return Err(invalid(format!(
                "name_prefix must be 1 to {MAX_NAME_PREFIX_LEN} characters"
            )));
        }
        // The prefix must keep the display name a canonical id itself, so it
        // can never carry a path, whitespace or a look-alike.
        if CanonicalId::parse(&format!("{prefix}x")).is_err() {
            return Err(invalid(
                "name_prefix may only hold ASCII letters, digits, `-`, `_` and `.`",
            ));
        }
        if self.host_arch != GuestArch::X86_64 {
            return Err(invalid(
                "only x86_64 hosts are supported; UGOS KVM has not been seen on another architecture",
            ));
        }
        for (id, t) in &self.templates {
            t.validate(self.host_arch)
                .map_err(|why| invalid(format!("template {id}: {why}")))?;
        }
        Ok(())
    }
}

impl VmTemplate {
    fn validate(&self, host: GuestArch) -> Result<(), String> {
        if self.arch != host {
            return Err(format!(
                "declares guest architecture {:?} on a {host:?} host; guests are not emulated",
                self.arch
            ));
        }
        if self.vcpus == 0 || self.memory_mib == 0 || self.disk_gib == 0 {
            return Err("vcpus, memory_mib and disk_gib must all be above zero".into());
        }
        // Keep every size well inside what UGOS's i64 KiB fields can hold.
        if self.memory_mib > 1 << 30 || self.disk_gib > 1 << 30 || self.vcpus > 1024 {
            return Err("a size is implausibly large".into());
        }
        let k = &self.keyboard;
        let keymap_ok = (2..=8).contains(&k.len())
            && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
            && k != "en";
        if !keymap_ok {
            return Err("keyboard must be a QEMU keymap such as `en-us` or `de`".into());
        }
        if self.provenance.trim().is_empty() {
            return Err("provenance must say where the template came from".into());
        }
        Ok(())
    }
}
