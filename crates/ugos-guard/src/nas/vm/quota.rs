//! Quota arithmetic over the guard's own record.
//!
//! Usage is counted from the ownership record and its creation-time allocation, not from what the NAS reports, so a VM resized in the web UI
//! cannot make room for more. Anything the guard cannot account for refuses
//! the create rather than counting as zero.

use serde::Serialize;

use super::config::{VmConfig, VmQuota, VmTemplate};
use crate::id::ResourceKind;
use crate::ownership::Ownership;
use crate::principal::PrincipalId;
use crate::refusal::{Refusal, RefusalCode};

/// What a principal's guard-made VMs add up to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    /// VMs.
    pub vms: u32,
    /// Virtual CPUs.
    pub vcpus: u64,
    /// Memory in MiB.
    pub memory_mib: u64,
    /// Disk in GiB.
    pub disk_gib: u64,
}

impl Usage {
    fn add(self, t: &VmTemplate) -> Self {
        Self {
            vms: self.vms.saturating_add(1),
            vcpus: self.vcpus.saturating_add(u64::from(t.vcpus)),
            memory_mib: self.memory_mib.saturating_add(t.memory_mib),
            disk_gib: self.disk_gib.saturating_add(t.disk_gib),
        }
    }
}

fn exceeded(why: String) -> Refusal {
    Refusal::new(RefusalCode::QuotaExceeded, why)
}

/// What `owner`'s managed VMs use now.
///
/// # Errors
///
/// Refuses with [`RefusalCode::QuotaExceeded`] when a managed VM's template
/// is missing or no longer approved, since its size is then unknown.
pub fn usage(
    config: &VmConfig,
    ownership: &Ownership,
    owner: &PrincipalId,
) -> Result<Usage, Refusal> {
    let mut total = Usage::default();
    for m in ownership
        .owned_by(owner)
        .filter(|m| m.resource.kind == ResourceKind::Vm)
    {
        let _ = m
            .template
            .as_ref()
            .and_then(|t| config.templates.get(t))
            .ok_or_else(|| {
                exceeded(format!(
                    "cannot account for {}: its template is no longer approved; retire it first",
                    m.resource.id
                ))
            })?;
        let size = ownership
            .vm_allocations
            .get(&m.resource.id)
            .filter(|a| a.vcpus > 0 && a.memory_mib > 0 && a.disk_gib > 0)
            .ok_or_else(|| exceeded(format!("missing allocation for {}", m.resource.id)))?;
        total.vms = total.vms.saturating_add(1);
        total.vcpus = total.vcpus.saturating_add(u64::from(size.vcpus));
        total.memory_mib = total.memory_mib.saturating_add(size.memory_mib);
        total.disk_gib = total.disk_gib.saturating_add(size.disk_gib);
    }
    Ok(total)
}

/// Check that `owner` may add one VM from `template`, and return the usage
/// it would bring them to.
///
/// # Errors
///
/// Refuses with [`RefusalCode::QuotaExceeded`] when the principal has no
/// quota, when usage cannot be counted, or when any limit would be passed.
pub fn check(
    config: &VmConfig,
    ownership: &Ownership,
    owner: &PrincipalId,
    template: &VmTemplate,
) -> Result<Usage, Refusal> {
    let quota: &VmQuota = config
        .quotas
        .get(owner)
        .ok_or_else(|| exceeded(format!("{owner} has no VM quota")))?;
    let after = usage(config, ownership, owner)?.add(template);
    let over = |what: &str, have: u64, max: u64| {
        exceeded(format!(
            "{what} would reach {have}, over the quota of {max}"
        ))
    };
    if after.vms > quota.max_vms {
        return Err(over("VMs", after.vms.into(), quota.max_vms.into()));
    }
    if after.vcpus > u64::from(quota.max_vcpus) {
        return Err(over("vCPUs", after.vcpus, quota.max_vcpus.into()));
    }
    if after.memory_mib > quota.max_memory_mib {
        return Err(over("memory (MiB)", after.memory_mib, quota.max_memory_mib));
    }
    if after.disk_gib > quota.max_disk_gib {
        return Err(over("disk (GiB)", after.disk_gib, quota.max_disk_gib));
    }
    Ok(after)
}
