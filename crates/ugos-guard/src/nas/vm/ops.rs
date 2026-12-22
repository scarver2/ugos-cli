//! The lifecycle itself, written against the few NAS calls it needs.
//!
//! [`Hypervisor`] is the narrow slice of `KvmApi` the lifecycle uses. It
//! exists so the decisions here can be tested against a scripted NAS without
//! a network, and so it is plain which UGOS endpoints a guard-made VM can
//! ever reach: nothing outside this trait is called.

use std::future::Future;

use serde_json::json;
use ugos_client::UgosClient;
use ugos_client::api::kvm::{KvmApi, MemoryStatus};
use ugos_client::error::UgosError;
use ugos_client::types::kvm::{ImageInfo, NetworkSummary, Snapshot, VmDetail, VmSummary};

use super::config::{TemplateSource, VmConfig, VmTemplate};
use super::{identity, quota, spec};
use crate::action::{Action, VmRevert, VmStop};
use crate::backend::{Context, Done};
use crate::id::CanonicalId;
use crate::ownership::Managed;
use crate::refusal::{Refusal, RefusalCode};

/// The NAS calls the VM lifecycle uses. Every VM argument is UGOS's internal
/// name, never a display name.
pub trait Hypervisor: Sync {
    /// Every VM.
    fn vms(&self) -> impl Future<Output = Result<Vec<VmSummary>, Refusal>> + Send;
    /// Whether UGOS considers the display name taken.
    fn name_taken(&self, display: &str) -> impl Future<Output = Result<bool, Refusal>> + Send;
    /// Every virtual network.
    fn networks(&self) -> impl Future<Output = Result<Vec<NetworkSummary>, Refusal>> + Send;
    /// Every registered image.
    fn images(&self) -> impl Future<Output = Result<Vec<ImageInfo>, Refusal>> + Send;
    /// Whether the host can back `bytes` of guest memory.
    fn memory(&self, bytes: i64) -> impl Future<Output = Result<MemoryStatus, Refusal>> + Send;
    /// Create a VM; returns the internal name UGOS gave it, or empty.
    fn create(&self, spec: &VmDetail) -> impl Future<Output = Result<String, Refusal>> + Send;
    /// Power on.
    fn start(&self, vm: &str) -> impl Future<Output = Result<(), Refusal>> + Send;
    /// Shut down.
    fn stop(&self, vm: &str, force: bool) -> impl Future<Output = Result<(), Refusal>> + Send;
    /// Delete.
    fn delete(&self, vm: &str) -> impl Future<Output = Result<(), Refusal>> + Send;
    /// The VM's snapshots.
    fn snapshots(&self, vm: &str) -> impl Future<Output = Result<Vec<Snapshot>, Refusal>> + Send;
    /// Take a snapshot; returns UGOS's name for it.
    fn snapshot(&self, vm: &str) -> impl Future<Output = Result<String, Refusal>> + Send;
    /// Return to a snapshot.
    fn revert(
        &self,
        vm: &str,
        snapshot: &str,
        snapshot_first: bool,
    ) -> impl Future<Output = Result<(), Refusal>> + Send;
}

#[allow(clippy::needless_pass_by_value)]
fn nas(e: UgosError) -> Refusal {
    Refusal::new(RefusalCode::BackendError, format!("the NAS failed: {e}"))
}

impl Hypervisor for UgosClient {
    async fn vms(&self) -> Result<Vec<VmSummary>, Refusal> {
        self.vm_list().await.map_err(nas)
    }
    async fn name_taken(&self, display: &str) -> Result<bool, Refusal> {
        self.vm_name_taken(display).await.map_err(nas)
    }
    async fn networks(&self) -> Result<Vec<NetworkSummary>, Refusal> {
        self.network_list().await.map_err(nas)
    }
    async fn images(&self) -> Result<Vec<ImageInfo>, Refusal> {
        self.image_list().await.map_err(nas)
    }
    async fn memory(&self, bytes: i64) -> Result<MemoryStatus, Refusal> {
        self.check_memory(bytes).await.map_err(nas)
    }
    async fn create(&self, spec: &VmDetail) -> Result<String, Refusal> {
        self.vm_create(spec).await.map_err(nas)
    }
    async fn start(&self, vm: &str) -> Result<(), Refusal> {
        self.vm_start(vm).await.map_err(nas)
    }
    async fn stop(&self, vm: &str, force: bool) -> Result<(), Refusal> {
        self.vm_stop(vm, force).await.map_err(nas)
    }
    async fn delete(&self, vm: &str) -> Result<(), Refusal> {
        self.vm_delete(vm).await.map_err(nas)
    }
    async fn snapshots(&self, vm: &str) -> Result<Vec<Snapshot>, Refusal> {
        self.snapshot_list(vm).await.map_err(nas)
    }
    async fn snapshot(&self, vm: &str) -> Result<String, Refusal> {
        self.snapshot_create(vm).await.map_err(nas)
    }
    async fn revert(&self, vm: &str, snapshot: &str, snapshot_first: bool) -> Result<(), Refusal> {
        self.snapshot_revert(vm, snapshot, snapshot_first)
            .await
            .map_err(nas)
    }
}

fn disabled() -> Refusal {
    Refusal::new(
        RefusalCode::BackendError,
        "VM actions are turned off in the guard's configuration",
    )
}

/// Whether a VM with canonical id `id` is on the NAS, managed or not.
///
/// # Errors
///
/// Refuses when VM actions are off, the configuration is invalid, or the NAS
/// cannot be read.
pub async fn exists<H: Hypervisor>(
    hv: &H,
    config: &VmConfig,
    id: &CanonicalId,
) -> Result<bool, Refusal> {
    if !config.enabled {
        return Err(disabled());
    }
    config.validate()?;
    let vms = hv.vms().await?;
    if identity::present(config, &vms, id) {
        return Ok(true);
    }
    hv.name_taken(&config.display_name(id)).await
}

/// Perform one allowed VM action.
///
/// # Errors
///
/// Refuses as described for each action in `docs/guard-vm.md`.
pub async fn run<H: Hypervisor>(
    hv: &H,
    config: &VmConfig,
    ctx: Context<'_>,
) -> Result<Done, Refusal> {
    if !config.enabled {
        return Err(disabled());
    }
    config.validate()?;
    let op = &ctx.request.op;
    if let Action::VmCreate(p) = op {
        if ctx.managed.is_some() {
            return Err(Refusal::new(
                RefusalCode::AlreadyExists,
                "the VM is already managed",
            ));
        }
        return create(hv, config, ctx, &p.template).await;
    }
    let managed = ctx.managed.ok_or_else(|| {
        Refusal::new(
            RefusalCode::Unmanaged,
            "the VM is not in the ownership record",
        )
    })?;
    if managed.owner != ctx.principal.id && ctx.request.grant.is_none() {
        // The policy decides this; refusing here too costs nothing.
        return Err(Refusal::new(
            RefusalCode::ForeignResource,
            "the VM belongs to another principal",
        ));
    }
    match op {
        Action::VmStart => start(hv, config, managed).await,
        Action::VmStop(p) => stop(hv, config, managed, p).await,
        Action::VmSnapshot => snapshot(hv, config, managed).await,
        Action::VmRevert(p) => revert(hv, config, managed, p).await,
        Action::VmRetire => retire(hv, config, managed).await,
        _ => Err(Refusal::new(
            RefusalCode::InvalidRequest,
            format!("{} is not a VM action", op.name()),
        )),
    }
}

/// Re-read the listing and confirm the record still names this VM.
async fn current<H: Hypervisor>(
    hv: &H,
    config: &VmConfig,
    managed: &Managed,
) -> Result<(VmSummary, String), Refusal> {
    let vms = hv.vms().await?;
    let vm = identity::verify(config, &vms, managed)?.clone();
    let backend = vm.vir_name.clone();
    Ok((vm, backend))
}

fn result(managed: &Managed, backend: &str, action: &str, extra: serde_json::Value) -> Done {
    let mut v = json!({
        "vm": managed.resource.id,
        "backend_id": backend,
        "action": action,
    });
    if let (Some(obj), serde_json::Value::Object(more)) = (v.as_object_mut(), extra) {
        obj.extend(more);
    }
    Done::result(v)
}

async fn create<H: Hypervisor>(
    hv: &H,
    config: &VmConfig,
    ctx: Context<'_>,
    template_id: &CanonicalId,
) -> Result<Done, Refusal> {
    let id = &ctx.request.resource.id;
    let template = config.templates.get(template_id).ok_or_else(|| {
        Refusal::new(
            RefusalCode::ForbiddenParameter,
            format!("{template_id} is not an approved template"),
        )
    })?;
    let usage = quota::check(config, ctx.ownership, &ctx.principal.id, template)?;

    let display = config.display_name(id);
    let vms = hv.vms().await?;
    if identity::present(config, &vms, id) || hv.name_taken(&display).await? {
        return Err(Refusal::new(
            RefusalCode::AlreadyExists,
            "a VM with that name already exists on the NAS",
        ));
    }

    let image = placement(hv, template).await?;

    let bytes = spec::memory_kib(template)?.saturating_mul(1024);
    match hv.memory(bytes).await? {
        MemoryStatus::Fits => {}
        MemoryStatus::Tight | MemoryStatus::TooMuch => {
            return Err(Refusal::new(
                RefusalCode::QuotaExceeded,
                "the NAS does not have that much memory free",
            ));
        }
    }

    let body = spec::build(template, &display, &image)?;
    spec::check_confined(&body)?;

    let created = hv.create(&body).await;
    let backend = match created {
        Ok(name) if !name.is_empty() => name,
        Ok(_) => {
            let note = roll_back(hv, &display).await;
            return Err(Refusal::new(
                RefusalCode::BackendError,
                format!("the NAS did not report the new VM; {note}"),
            ));
        }
        Err(e) => {
            let note = roll_back(hv, &display).await;
            return Err(Refusal::new(e.code, format!("{}; {note}", e.message)));
        }
    };

    // Read it back: the VM must be there under the name we gave it.
    let vms = hv.vms().await.unwrap_or_default();
    let mut matching = vms.iter().filter(|v| v.vir_name == backend);
    let ok = matching
        .next()
        .is_some_and(|v| v.vir_display_name == display)
        && matching.next().is_none();
    if !ok {
        let note = roll_back(hv, &display).await;
        return Err(Refusal::new(
            RefusalCode::Conflict,
            format!("the new VM did not read back as created; {note}"),
        ));
    }

    Ok(Done {
        result: json!({
            "vm": id,
            "backend_id": backend,
            "action": "vm.create",
            "display_name": display,
            "template": template_id,
            "provenance": template.provenance,
            "arch": template.arch,
            "vcpus": template.vcpus,
            "memory_mib": template.memory_mib,
            "disk_gib": template.disk_gib,
            "network": template.network,
            "usage_after": usage,
        }),
        backend_id: Some(backend),
    })
}

/// Check the template's network on the NAS and find its image there.
async fn placement<H: Hypervisor>(hv: &H, template: &VmTemplate) -> Result<ImageInfo, Refusal> {
    let networks = hv.networks().await?;
    if !networks
        .iter()
        .any(|n| n.network_name == template.network.as_str() && n.network_valid)
    {
        return Err(Refusal::new(
            RefusalCode::Conflict,
            format!(
                "network {} is not a valid virtual network on the NAS",
                template.network
            ),
        ));
    }

    let TemplateSource::Image(image_name) = &template.source;
    let images = hv.images().await?;
    let mut named = images
        .iter()
        .filter(|i| i.image_name == image_name.as_str());
    let image = named.next().ok_or_else(|| {
        Refusal::new(
            RefusalCode::Conflict,
            format!("image {image_name} is not registered on the NAS"),
        )
    })?;
    if named.next().is_some() {
        return Err(Refusal::new(
            RefusalCode::Conflict,
            format!("more than one image is named {image_name}"),
        ));
    }
    spec::check_image(image)?;
    Ok(image.clone())
}

/// Undo a create that may have half-happened.
///
/// The display name was free a moment before and the guard holds its state
/// lock, so a VM that now carries it can only be the one just attempted.
/// Only exactly one such VM is removed; anything else is left for a person.
async fn roll_back<H: Hypervisor>(hv: &H, display: &str) -> String {
    let Ok(vms) = hv.vms().await else {
        return "could not check for a half-created VM; inspect the NAS".to_owned();
    };
    let found: Vec<&VmSummary> = vms
        .iter()
        .filter(|v| v.vir_display_name == display)
        .collect();
    match found.as_slice() {
        [] => "nothing was left behind".to_owned(),
        [vm] => match hv.delete(&vm.vir_name).await {
            Ok(()) => "the half-created VM was deleted".to_owned(),
            Err(_) => "a half-created VM could not be deleted; inspect the NAS".to_owned(),
        },
        _ => "several VMs carry the name; inspect the NAS".to_owned(),
    }
}

async fn start<H: Hypervisor>(
    hv: &H,
    config: &VmConfig,
    managed: &Managed,
) -> Result<Done, Refusal> {
    let (vm, backend) = current(hv, config, managed).await?;
    if vm.status == "running" {
        return Ok(result(
            managed,
            &backend,
            "vm.start",
            json!({"changed": false}),
        ));
    }
    hv.start(&backend).await?;
    Ok(result(
        managed,
        &backend,
        "vm.start",
        json!({"changed": true}),
    ))
}

async fn stop<H: Hypervisor>(
    hv: &H,
    config: &VmConfig,
    managed: &Managed,
    p: &VmStop,
) -> Result<Done, Refusal> {
    let (vm, backend) = current(hv, config, managed).await?;
    if identity::is_shut_off(&vm) {
        return Ok(result(
            managed,
            &backend,
            "vm.stop",
            json!({"changed": false}),
        ));
    }
    hv.stop(&backend, p.force).await?;
    Ok(result(
        managed,
        &backend,
        "vm.stop",
        json!({"changed": true, "force": p.force}),
    ))
}

async fn snapshot<H: Hypervisor>(
    hv: &H,
    config: &VmConfig,
    managed: &Managed,
) -> Result<Done, Refusal> {
    let (_, backend) = current(hv, config, managed).await?;
    let held = hv.snapshots(&backend).await?.len();
    if held >= config.max_snapshots_per_vm as usize {
        return Err(Refusal::new(
            RefusalCode::QuotaExceeded,
            format!(
                "the VM already holds {held} snapshots, the limit is {}",
                config.max_snapshots_per_vm
            ),
        ));
    }
    let name = hv.snapshot(&backend).await?;
    Ok(result(
        managed,
        &backend,
        "vm.snapshot",
        json!({"snapshot": name}),
    ))
}

async fn revert<H: Hypervisor>(
    hv: &H,
    config: &VmConfig,
    managed: &Managed,
    p: &VmRevert,
) -> Result<Done, Refusal> {
    let (_, backend) = current(hv, config, managed).await?;
    let snapshots = hv.snapshots(&backend).await?;
    let target = identity::own_snapshot(&snapshots, &backend, &p.snapshot)?;
    let first = config.revert_snapshot_first;
    if first && snapshots.len() >= config.max_snapshots_per_vm as usize {
        return Err(Refusal::new(
            RefusalCode::QuotaExceeded,
            "no room for the snapshot taken before a revert; retire the VM or raise the limit",
        ));
    }
    hv.revert(&backend, &target.name, first).await?;
    Ok(result(
        managed,
        &backend,
        "vm.revert",
        json!({"snapshot": target.name, "snapshot_first": first}),
    ))
}

async fn retire<H: Hypervisor>(
    hv: &H,
    config: &VmConfig,
    managed: &Managed,
) -> Result<Done, Refusal> {
    let (vm, backend) = current(hv, config, managed).await?;
    let mut stopped = false;
    if !identity::is_shut_off(&vm) {
        hv.stop(&backend, true).await?;
        stopped = true;
        let (vm, _) = current(hv, config, managed).await?;
        if !identity::is_shut_off(&vm) {
            return Err(Refusal::new(
                RefusalCode::BackendError,
                "the VM did not shut off; retire it again shortly",
            ));
        }
    }
    hv.delete(&backend).await?;
    let vms = hv.vms().await?;
    if vms.iter().any(|v| v.vir_name == backend) {
        return Err(Refusal::new(
            RefusalCode::BackendError,
            "the NAS still lists the VM after deleting it; it stays in the record",
        ));
    }
    Ok(result(
        managed,
        &backend,
        "vm.retire",
        json!({"stopped_first": stopped}),
    ))
}
