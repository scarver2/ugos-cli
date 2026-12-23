//! Confirm that the VM the record names is still the one on the NAS.
//!
//! Between the guard creating a VM and acting on it, anyone with the web UI
//! can delete it, rename it, or make another with the same display name. The
//! record keeps UGOS's internal name (a UUID UGOS chose), so the check is
//! against that, and every mutating action re-reads the listing first.

use ugos_client::types::kvm::{Snapshot, VmSummary};

use super::config::VmConfig;
use crate::id::CanonicalId;
use crate::ownership::Managed;
use crate::refusal::{Refusal, RefusalCode};

fn conflict(why: impl Into<String>) -> Refusal {
    Refusal::new(RefusalCode::Conflict, why)
}

/// Whether a VM with canonical id `id` is on the NAS, managed or not: one
/// whose display name is the guard's name for `id`, or whose internal name
/// is `id` itself.
///
/// The display name is compared ignoring ASCII case, the way the client
/// resolves names, so a VM differing only in case also counts as taken.
#[must_use]
pub fn present(config: &VmConfig, vms: &[VmSummary], id: &CanonicalId) -> bool {
    let display = config.display_name(id);
    vms.iter()
        .any(|v| v.vir_display_name.eq_ignore_ascii_case(&display) || v.vir_name == id.as_str())
}

/// The listing entry for the managed VM, after checking it is still the one
/// the guard created.
///
/// # Errors
///
/// Refuses with [`RefusalCode::Conflict`] when the record carries no NAS id,
/// when no VM or more than one VM has that internal name, when the VM's
/// display name changed, or when another VM's display name equals the
/// internal name (the client would then be unable to tell them apart).
pub fn verify<'a>(
    config: &VmConfig,
    vms: &'a [VmSummary],
    managed: &Managed,
) -> Result<&'a VmSummary, Refusal> {
    let backend = managed
        .backend_id
        .as_deref()
        .filter(|b| !b.is_empty())
        .ok_or_else(|| conflict("the ownership record holds no NAS id for this VM"))?;
    let mut matching = vms.iter().filter(|v| v.vir_name == backend);
    let vm = matching
        .next()
        .ok_or_else(|| conflict("the VM is no longer on the NAS"))?;
    if matching.next().is_some() {
        return Err(conflict("more than one VM carries the recorded NAS id"));
    }
    let expected = config.display_name(&managed.resource.id);
    if vm.vir_display_name != expected {
        return Err(conflict(
            "the VM on the NAS no longer carries the name the guard gave it",
        ));
    }
    // The client resolves a name by internal name or display name, whichever
    // entry comes first. Another VM displayed as our UUID could be picked.
    if vms
        .iter()
        .any(|v| v.vir_name != backend && v.vir_display_name.eq_ignore_ascii_case(backend))
    {
        return Err(conflict(
            "another VM is displayed under this VM's NAS id; refusing to guess",
        ));
    }
    Ok(vm)
}

/// Whether the listing shows the VM as shut off.
#[must_use]
pub fn is_shut_off(vm: &VmSummary) -> bool {
    vm.status == "shutoff"
}

/// The snapshot named `name` among `snapshots` of the VM with internal name
/// `backend`, after checking it is that VM's.
///
/// UGOS names snapshots `<vm-uuid>_<timestamp>` and reports the owning VM's
/// UUID with each one; both must agree with the VM, so a snapshot of another
/// VM is refused even if a listing were to include it.
///
/// # Errors
///
/// Refuses with [`RefusalCode::ForeignResource`] when no snapshot of this VM
/// has that name.
pub fn own_snapshot<'a>(
    snapshots: &'a [Snapshot],
    backend: &str,
    name: &CanonicalId,
) -> Result<&'a Snapshot, Refusal> {
    let prefix = format!("{backend}_");
    snapshots
        .iter()
        .find(|s| {
            s.name == name.as_str()
                && s.name.starts_with(&prefix)
                && (s.vir_name.is_empty() || s.vir_name == backend)
        })
        .ok_or_else(|| {
            Refusal::new(
                RefusalCode::ForeignResource,
                "that snapshot does not belong to this VM",
            )
        })
}
