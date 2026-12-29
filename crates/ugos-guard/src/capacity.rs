//! What the NAS can still carry for every principal together.
//!
//! Quotas are per principal, so each can keep to its own while all of them
//! together run the NAS short. Before anything is created, started or made
//! larger, the guard therefore checks two more things under the same lock:
//!
//! - **The budget.** Everything it manages, whoever owns it, running or not,
//!   plus the new request, fits into limits the operator set for all of them.
//! - **The headroom.** Fresh readings from the NAS leave a reserve free even
//!   if everything it manages grows to all it was given.
//!
//! What a resource was given is written into the ownership record before the
//! NAS is asked for anything, and stays there while a request is unresolved.
//! A missing setting, reservation or reading refuses the request.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use ugos_client::types::telemetry::{
    CapacitySnapshot, Measurement, MeasurementKind, Provider, RunState, Unit,
};

use crate::action::Action;
use crate::id::{CanonicalId, ResourceKind};
use crate::nas::compose::ComposeConfig;
use crate::nas::compose::spec::Usage;
use crate::nas::vm::VmConfig;
use crate::ownership::Ownership;
use crate::refusal::{Refusal, RefusalCode};
use crate::request::Request;

const MIB: u64 = 1024 * 1024;

/// Least storage budgeted per service. Its logs alone may take 30 MB.
pub const MIN_SERVICE_STORAGE: u64 = 32;

/// Longest age of a reading the operator may allow, in seconds.
pub const MAX_READING_AGE: u64 = 300;

const fn default_age() -> u64 {
    120
}

/// Limits for everything the guard manages, set by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityConfig {
    /// Most memory all managed resources may be given together, in MiB.
    pub max_memory_mib: u64,
    /// Most CPU they may be given together, in thousandths of a core.
    pub max_cpu_millis: u64,
    /// Memory that must stay available on the NAS, in MiB.
    pub memory_reserve_mib: u64,
    /// Share of each volume that must stay free, in percent.
    pub free_percent: u64,
    /// Most storage they may be given together on each volume, in MiB. A
    /// volume not named here takes nothing new.
    pub volumes: BTreeMap<CanonicalId, u64>,
    /// The volume the Docker app keeps its named volumes on.
    pub compose_volume: CanonicalId,
    /// Memory a VM takes on the NAS beyond what its guest is given, in MiB.
    pub vm_overhead_mib: u64,
    /// Storage budgeted for each Compose service's logs and the files it
    /// writes outside a volume, in MiB, at least [`MIN_SERVICE_STORAGE`].
    /// Docker enforces only the part for logs.
    pub service_storage_mib: u64,
    /// Whether memory a running VM is reported to hold is not expected again.
    /// Off unless set: only for a NAS where that figure has been verified.
    #[serde(default)]
    pub credit_running_vms: bool,
    /// Oldest reading accepted, in seconds, 1 to [`MAX_READING_AGE`].
    #[serde(default = "default_age")]
    pub max_age_seconds: u64,
}

impl CapacityConfig {
    /// Check what parsing alone cannot.
    ///
    /// # Errors
    ///
    /// Returns the first problem found.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.max_memory_mib == 0 || self.max_cpu_millis == 0 {
            return Err("max_memory_mib and max_cpu_millis must be above zero");
        }
        if self.memory_reserve_mib == 0 {
            return Err("memory_reserve_mib must be above zero");
        }
        if self.vm_overhead_mib == 0 {
            return Err("vm_overhead_mib must be above zero");
        }
        if self.service_storage_mib < MIN_SERVICE_STORAGE {
            return Err("service_storage_mib must be 32 or more");
        }
        if !(1..=99).contains(&self.free_percent) {
            return Err("free_percent must be 1 to 99");
        }
        if !(1..=MAX_READING_AGE).contains(&self.max_age_seconds) {
            return Err("max_age_seconds must be 1 to 300");
        }
        if !self.volumes.contains_key(&self.compose_volume) {
            return Err("compose_volume must be one of volumes");
        }
        Ok(())
    }
}

/// The most one managed resource can use, as it was when it was requested.
/// A later edit of its template does not change it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reservation {
    /// Memory in MiB.
    pub memory_mib: u64,
    /// CPU in thousandths of a core.
    pub cpu_millis: u64,
    /// Storage in MiB.
    pub storage_mib: u64,
    /// The part of it that stays when the resource is removed: a project's
    /// named volumes, which the guard never deletes.
    pub volumes_mib: u64,
    /// The part of the memory that is a VM's overhead and not its guest's.
    pub overhead_mib: u64,
    /// Snapshots it has room for, for a VM.
    pub snapshots: u32,
    /// The volume that storage is on.
    pub volume: CanonicalId,
}

impl Reservation {
    /// What is still taken once the resource itself is gone, if anything.
    #[must_use]
    pub fn left_behind(self) -> Option<Self> {
        (self.volumes_mib > 0).then_some(Self {
            memory_mib: 0,
            cpu_millis: 0,
            storage_mib: self.volumes_mib,
            overhead_mib: 0,
            snapshots: 0,
            ..self
        })
    }
}

fn over(why: &str) -> Refusal {
    Refusal::new(RefusalCode::QuotaExceeded, why)
}

fn unread(what: &str) -> Refusal {
    Refusal::new(
        RefusalCode::BackendError,
        format!("the NAS gave no current reading of its {what}, so nothing may grow"),
    )
}

fn unapproved(template: &CanonicalId) -> Refusal {
    Refusal::new(
        RefusalCode::ForbiddenParameter,
        format!("{template} is not an approved template"),
    )
}

/// Whether `op` can make something on the NAS use more than before.
///
/// Exhaustive on purpose: a new action does not compile until someone
/// decides. A restart is always refused, so it grows nothing.
#[must_use]
pub const fn grows(op: &Action) -> bool {
    match op {
        Action::VmCreate(_)
        | Action::VmStart
        | Action::VmSnapshot
        | Action::VmRevert(_)
        | Action::ComposeCreate(_)
        | Action::ComposeUpdate(_)
        | Action::ComposeStart => true,
        Action::VmStop(_)
        | Action::VmRetire
        | Action::ComposeStop
        | Action::ComposeRestart
        | Action::ComposeStatus
        | Action::ComposeLogs(_)
        | Action::ComposeRemove
        | Action::InventoryList(_)
        | Action::DiagnosticsRun
        | Action::TelemetrySnapshot => false,
    }
}

/// What `op` asks to be given, if it asks for anything new.
fn wanted(
    op: &Action,
    config: &CapacityConfig,
    vm: &VmConfig,
    compose: &ComposeConfig,
) -> Result<Option<Reservation>, Refusal> {
    let template = match op {
        Action::VmCreate(p) => {
            let t = vm
                .templates
                .get(&p.template)
                .ok_or_else(|| unapproved(&p.template))?;
            // Every snapshot can come to hold as much as the disk itself.
            let disks = u64::from(vm.max_snapshots_per_vm).saturating_add(1);
            return Ok(Some(Reservation {
                memory_mib: t.memory_mib.saturating_add(config.vm_overhead_mib),
                cpu_millis: u64::from(t.vcpus).saturating_mul(1000),
                storage_mib: t.disk_gib.saturating_mul(1024).saturating_mul(disks),
                volumes_mib: 0,
                overhead_mib: config.vm_overhead_mib,
                snapshots: vm.max_snapshots_per_vm,
                volume: t.storage.clone(),
            }));
        }
        Action::ComposeCreate(p) => &p.template,
        Action::ComposeUpdate(p) => &p.template,
        _ => return Ok(None),
    };
    let t = compose
        .templates
        .get(template)
        .ok_or_else(|| unapproved(template))?;
    let usage = Usage::of(t);
    let services = t.services.len() as u64;
    Ok(Some(Reservation {
        memory_mib: usage.memory_mib,
        cpu_millis: usage.cpu_millis,
        storage_mib: usage
            .storage_mib
            .saturating_add(config.service_storage_mib.saturating_mul(services)),
        volumes_mib: usage.storage_mib,
        overhead_mib: 0,
        snapshots: 0,
        volume: config.compose_volume.clone(),
    }))
}

/// What everything managed was given, together.
#[derive(Debug, Default)]
struct Total {
    memory_mib: u64,
    cpu_millis: u64,
    storage_mib: BTreeMap<CanonicalId, u64>,
}

impl Total {
    fn add(&mut self, r: &Reservation) {
        self.memory_mib = self.memory_mib.saturating_add(r.memory_mib);
        self.cpu_millis = self.cpu_millis.saturating_add(r.cpu_millis);
        let storage = self.storage_mib.entry(r.volume.clone()).or_default();
        *storage = storage.saturating_add(r.storage_mib);
    }

    /// Everything on record. An unresolved update counts twice, as the old
    /// and as the new revision, because either or both may be there.
    fn of(ownership: &Ownership) -> Result<Self, Refusal> {
        let unaccounted = ownership
            .managed
            .keys()
            .any(|key| !ownership.reservations.contains_key(key))
            || ownership
                .updating_projects
                .values()
                .any(|p| p.reserved.is_none() && !p.start);
        if unaccounted {
            return Err(Refusal::new(
                RefusalCode::Conflict,
                "a managed resource has no recorded reservation; an operator must reconcile it before anything may grow",
            ));
        }
        let mut total = Self::default();
        ownership
            .reservations
            .values()
            .chain(ownership.left_behind.values())
            .for_each(|r| total.add(r));
        ownership
            .updating_projects
            .values()
            .filter_map(|p| p.reserved.as_ref())
            .for_each(|r| total.add(r));
        Ok(total)
    }
}

/// A growing request that fits the budget and still needs the headroom check.
#[derive(Debug)]
pub struct Plan<'a> {
    config: &'a CapacityConfig,
    ownership: &'a Ownership,
    total: Total,
    /// What to record for the request before it is sent, if anything new.
    pub reservation: Option<Reservation>,
}

/// Check `request` against the budget. `None` when it cannot grow anything.
///
/// # Errors
///
/// Refuses when no limits are configured, when something managed cannot be
/// accounted for, and with [`RefusalCode::QuotaExceeded`] when a limit would
/// be passed. The message never says how much others hold.
pub fn plan<'a>(
    config: Option<&'a CapacityConfig>,
    vm: &VmConfig,
    compose: &ComposeConfig,
    request: &Request,
    ownership: &'a Ownership,
) -> Result<Option<Plan<'a>>, Refusal> {
    if !grows(&request.op) {
        return Ok(None);
    }
    let config = config.ok_or_else(|| {
        Refusal::new(
            RefusalCode::BackendError,
            "no capacity limits are configured, so nothing may grow",
        )
    })?;
    config
        .validate()
        .map_err(|e| Refusal::new(RefusalCode::BackendError, format!("capacity: {e}")))?;
    let mut total = Total::of(ownership)?;
    let reservation = wanted(&request.op, config, vm, compose)?;
    if let Some(new) = &reservation {
        total.add(new);
    }
    // The room for snapshots is what was recorded, whatever the limit is now.
    if matches!(request.op, Action::VmSnapshot | Action::VmRevert(_)) {
        let recorded = ownership
            .reservations
            .get(&request.resource.to_string())
            .map_or(0, |r| r.snapshots);
        if vm.max_snapshots_per_vm > recorded {
            return Err(over(
                "more snapshots are allowed now than this VM was given room for",
            ));
        }
    }

    if total.memory_mib > config.max_memory_mib {
        return Err(over("this would pass the memory limit for all principals"));
    }
    if total.cpu_millis > config.max_cpu_millis {
        return Err(over("this would pass the CPU limit for all principals"));
    }
    if total
        .storage_mib
        .iter()
        .any(|(volume, mib)| *mib > config.volumes.get(volume).copied().unwrap_or(0))
    {
        return Err(over("this would pass the storage limit for all principals"));
    }
    Ok(Some(Plan {
        config,
        ownership,
        total,
        reservation,
    }))
}

/// A current, measured number of bytes; nothing derived, assigned or set.
fn bytes(m: &Measurement) -> Option<u64> {
    (m.kind == MeasurementKind::Actual && m.unit == Unit::Bytes)
        .then(|| m.current()?.as_u64())
        .flatten()
}

/// Bytes the task manager's share of memory in use leaves of `total`.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn left_of(total: u64, used_percent: &Measurement) -> Option<u64> {
    if used_percent.kind != MeasurementKind::Actual || used_percent.unit != Unit::Percent {
        return None;
    }
    let percent = used_percent.current()?.as_f64()?;
    (0.0..=100.0)
        .contains(&percent)
        .then(|| (total as f64 * (100.0 - percent) / 100.0) as u64)
}

impl Plan<'_> {
    /// Whether every answer of `provider` that counts arrived recently.
    fn fresh(&self, snapshot: &CapacitySnapshot, provider: Provider, now: u64) -> bool {
        let mut answers = snapshot
            .providers
            .iter()
            .filter(|p| p.provider == provider)
            .peekable();
        answers.peek().is_some()
            && answers.all(|p| {
                u64::try_from(p.observed_at)
                    .ok()
                    .and_then(|at| now.checked_sub(at))
                    .is_some_and(|age| age <= self.config.max_age_seconds)
            })
    }

    /// Memory running managed VMs already hold, in bytes, and so not to be
    /// expected again. Never more than each guest was given. It is read from the
    /// same answer as the host's own memory, so the two belong together.
    ///
    /// Containers get no such credit: their figure may include cache the NAS
    /// counts as available.
    fn held_by_vms(&self, snapshot: &CapacitySnapshot) -> u64 {
        if !self.config.credit_running_vms {
            return 0;
        }
        let ids = |id: &str| {
            self.ownership
                .managed
                .values()
                .filter(|m| m.resource.kind == ResourceKind::Vm)
                .filter(|m| m.backend_id.as_deref() == Some(id))
                .count()
        };
        self.ownership
            .managed
            .iter()
            .filter(|(_, m)| m.resource.kind == ResourceKind::Vm)
            .filter_map(|(key, m)| {
                let id = m.backend_id.as_deref().filter(|id| ids(id) == 1)?;
                let mut found = snapshot.vms.iter().filter(|vm| vm.id == id);
                let vm = found.next().filter(|vm| vm.state == RunState::Running)?;
                if found.next().is_some() {
                    return None;
                }
                // The overhead is an allowance nobody measured, so it stays
                // expected in full.
                let given = self.ownership.reservations.get(key)?;
                let given = given.memory_mib.saturating_sub(given.overhead_mib);
                Some(bytes(&vm.host_memory_used)?.min(given.saturating_mul(MIB)))
            })
            .fold(0, u64::saturating_add)
    }

    /// Check the request against what the NAS reports.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::BackendError`] when a needed reading is
    /// missing or too old, and with [`RefusalCode::QuotaExceeded`] when the
    /// reserve would not stay free.
    pub fn headroom(&self, snapshot: &CapacitySnapshot, now: u64) -> Result<(), Refusal> {
        let host = &snapshot.host;
        // Two sources, and the lower of what they say: the KVM app gives
        // bytes without a time, the task manager a share with one.
        let available = [Provider::KvmOverview, Provider::TaskManager]
            .into_iter()
            .all(|p| self.fresh(snapshot, p, now))
            .then(|| {
                let sampled = u64::try_from(host.memory_used_percent.sampled_at?).ok()?;
                // One from the future says that a clock is wrong.
                if now.checked_sub(sampled)? > self.config.max_age_seconds {
                    return None;
                }
                let total = bytes(&host.memory_total).filter(|total| *total > 0)?;
                let free = total.checked_sub(bytes(&host.memory_used)?)?;
                Some(free.min(left_of(total, &host.memory_used_percent)?))
            })
            .flatten()
            .ok_or_else(|| unread("memory"))?;
        let growth = self
            .total
            .memory_mib
            .saturating_mul(MIB)
            .saturating_sub(self.held_by_vms(snapshot));
        let reserve = self.config.memory_reserve_mib.saturating_mul(MIB);
        if available < growth.saturating_add(reserve) {
            return Err(over("the NAS does not have enough memory left"));
        }

        // Every volume anything is on, since all of them were promised room.
        for (id, mib) in &self.total.storage_mib {
            let mut found = snapshot.volumes.iter().filter(|v| v.id == id.as_str());
            let (total, free) = found
                .next()
                .filter(|_| {
                    found.next().is_none() && self.fresh(snapshot, Provider::StorageVolumes, now)
                })
                .and_then(|v| Some((bytes(&v.total)?, bytes(&v.available)?)))
                .filter(|(total, free)| *total > 0 && free <= total)
                .ok_or_else(|| unread("storage"))?;
            // How much of it is already written is not known, so all of it
            // is still expected.
            let growth = mib.saturating_mul(MIB);
            let left = u128::from(free.saturating_sub(growth)) * 100;
            if free < growth || left < u128::from(total) * u128::from(self.config.free_percent) {
                return Err(over("the NAS does not have enough storage left"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
