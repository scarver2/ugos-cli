//! Turn the reads into findings. No I/O here.

use std::fmt::Write as _;

use super::models::{self, FirmwareKnown};
use super::{Miss, Observations, Read, VmRead};
use crate::types::doctor::{
    Capability, Evidence, Finding, Inventory, Report, Status, Summary, Support, VmDiskInventory,
    VmInventory,
};
use crate::types::kvm::StorageInfo;

/// Version of the report's shape.
const SCHEMA: u32 = 1;

/// Less free host memory than this is worth a warning for new VMs.
const LOW_MEMORY: i64 = 1 << 30;

/// The privilege a denied read lacked.
const ADMIN: &str = "an administrator account";

const KVM_APP: &str = "the Virtual Machine app";

const DOCKER_APP: &str = "the Docker app";

/// A finding under construction.
struct F {
    id: &'static str,
    status: Status,
    evidence: Evidence,
    detail: String,
    missing: Option<String>,
    next_step: Option<String>,
}

impl F {
    fn new(
        id: &'static str,
        status: Status,
        evidence: Evidence,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id,
            status,
            evidence,
            detail: detail.into(),
            missing: None,
            next_step: None,
        }
    }

    fn missing(mut self, what: impl Into<String>) -> Self {
        self.missing = Some(what.into());
        self
    }

    fn next(mut self, what: impl Into<String>) -> Self {
        self.next_step = Some(what.into());
        self
    }

    fn at(self, now: i64) -> Finding {
        Finding {
            id: self.id.into(),
            status: self.status,
            evidence: self.evidence,
            observed_at: now,
            detail: self.detail,
            missing: self.missing,
            next_step: self.next_step,
        }
    }
}

/// The finding for a read that gave no answer. `app` names the app the read
/// belongs to, if any.
fn missed(id: &'static str, what: &str, miss: &Miss, app: Option<&str>) -> F {
    match miss {
        Miss::Denied => F::new(
            id,
            Status::Unavailable,
            Evidence::Observed,
            format!("UGOS refused to show {what} to this account"),
        )
        .missing(ADMIN)
        .next("run the report with an account that may read it, if the owner agrees"),
        Miss::AppMissing => {
            let app = app.unwrap_or("the app");
            F::new(
                id,
                Status::Unavailable,
                Evidence::Observed,
                format!("{what} needs {app}, which UGOS says is not installed"),
            )
            .missing(app)
        }
        Miss::AppFailing(msg) => F::new(
            id,
            Status::Fail,
            Evidence::Observed,
            format!(
                "{} is installed but its service answered an error: {msg}",
                app.unwrap_or("the app")
            ),
        )
        .next("look at the app in the UGOS web UI before relying on it"),
        Miss::Other(msg) => F::new(
            id,
            Status::Unknown,
            Evidence::Observed,
            format!("reading {what} failed: {msg}"),
        ),
    }
}

/// Judge everything that was read. `now` is Unix seconds.
#[must_use]
pub fn evaluate(obs: &Observations, now: i64) -> Report {
    let inventory = inventory(obs);
    let omitted_vms = obs
        .kvm_overview
        .as_ref()
        .map_or(0, |o| o.vm_list.len().saturating_sub(super::MAX_VM_DETAILS));
    let mut f = vec![
        identity(obs),
        firmware_validated(obs),
        firmware_channel(obs),
        model_notes(obs),
        kvm_app(obs),
        kvm_storage(obs),
        kvm_capacity(obs),
        kvm_vm_disks(obs, omitted_vms),
        docker_engine(obs),
        ssh_service(obs),
    ];
    f.extend(ssh_unexposed(obs));
    f.push(tailscale_dns(obs));
    f.push(recovery());
    let findings: Vec<Finding> = f.into_iter().map(|x| x.at(now)).collect();
    Report {
        schema: SCHEMA,
        observed_at: now,
        inventory,
        capabilities: capabilities(obs),
        vms: vm_inventory(obs),
        omitted_vms,
        summary: Summary::of(&findings),
        findings,
        references: models::references(),
    }
}

fn inventory(obs: &Observations) -> Inventory {
    let mut inv = Inventory {
        client_version: env!("CARGO_PKG_VERSION").into(),
        architecture: "unknown".into(),
        ..Inventory::default()
    };
    if let Ok(m) = &obs.machine {
        inv.model.clone_from(&m.common.model);
        inv.firmware.clone_from(&m.common.system_version);
        inv.beta = m.common.beta;
        if let Some(cpu) = m.hardware.cpu.first() {
            inv.cpu.clone_from(&cpu.model);
            inv.architecture = models::architecture(&cpu.model).into();
        }
        inv.memory_bytes = m.hardware.mem.iter().map(|x| x.size).sum();
    }
    if inv.memory_bytes == 0
        && let Ok(h) = &obs.kvm_host
    {
        inv.memory_bytes = h.memory;
    }
    inv
}

fn identity(obs: &Observations) -> F {
    match &obs.machine {
        Ok(m) => F::new(
            "system.identity",
            if m.common.model.trim().is_empty() || m.common.system_version.trim().is_empty() {
                Status::Unknown
            } else {
                Status::Pass
            },
            Evidence::Observed,
            format!(
                "model {}, UGOS {}",
                or_unknown(&m.common.model),
                or_unknown(&m.common.system_version)
            ),
        ),
        Err(miss) => missed("system.identity", "the machine information", miss, None),
    }
}

fn or_unknown(s: &str) -> &str {
    if s.trim().is_empty() { "unknown" } else { s }
}

fn firmware_validated(obs: &Observations) -> F {
    let id = "firmware.validated";
    let m = match &obs.machine {
        Ok(m) => m,
        Err(miss) => return missed(id, "the model and firmware", miss, None),
    };
    let (model, build) = (m.common.model.as_str(), m.common.system_version.as_str());
    if model.trim().is_empty() || build.trim().is_empty() {
        return F::new(
            id,
            Status::Unknown,
            Evidence::Observed,
            "UGOS did not name the model or the firmware build",
        );
    }
    let report = "if a command misbehaves, report the model and build with it";
    match models::firmware_known(model, build) {
        FirmwareKnown::Validated => F::new(
            id,
            Status::Pass,
            Evidence::SourceDerived,
            format!(
                "this project ran its commands on a {model} with UGOS {build}; that does \
                 not prove every command works on this unit"
            ),
        ),
        FirmwareKnown::ModelOnly => F::new(
            id,
            Status::Unknown,
            Evidence::SourceDerived,
            format!(
                "this project tested the {model}, but not UGOS {build}; UGOS moves fields \
                 between builds"
            ),
        )
        .next(report),
        FirmwareKnown::Reported => F::new(
            id,
            Status::Unknown,
            Evidence::CommunityClaim,
            format!("the {model} on a build like {build} was reported working, not verified"),
        )
        .next(report),
        FirmwareKnown::Unlisted => F::new(
            id,
            Status::Unknown,
            Evidence::SourceDerived,
            format!("the {model} with UGOS {build} is not among the devices this project tested"),
        )
        .next(report),
    }
}

fn firmware_channel(obs: &Observations) -> F {
    let id = "firmware.channel";
    match &obs.machine {
        Ok(m) if m.common.beta => F::new(
            id,
            Status::Warn,
            Evidence::Observed,
            "the firmware is a beta build",
        )
        .next("expect API changes; compare results with the web UI"),
        Ok(_) => F::new(
            id,
            Status::Pass,
            Evidence::Observed,
            "the firmware is a release build",
        ),
        Err(miss) => missed(id, "the firmware channel", miss, None),
    }
}

fn model_notes(obs: &Observations) -> F {
    let id = "model.notes";
    let m = match &obs.machine {
        Ok(m) => m,
        Err(miss) => return missed(id, "the model", miss, None),
    };
    let model = or_unknown(&m.common.model);
    models::note_for(model).map_or_else(
        || {
            F::new(
                id,
                Status::NotApplicable,
                Evidence::SourceDerived,
                format!(
                    "no model-specific notes for the {model}; notes about other models are \
                     not applied"
                ),
            )
        },
        |note| {
            F::new(
                id,
                Status::Unknown,
                Evidence::CommunityClaim,
                format!("for the {}: {}", note.model, note.summary),
            )
            .next(format!(
                "read {} and confirm on this unit before relying on any of it",
                note.runbook
            ))
        },
    )
}

fn kvm_app(obs: &Observations) -> F {
    let id = "kvm.app";
    match &obs.kvm_host {
        Ok(h) => F::new(
            id,
            Status::Pass,
            Evidence::Observed,
            format!(
                "the Virtual Machine app answers: {} cores, {} GiB for the host",
                h.cores,
                h.memory >> 30
            ),
        ),
        Err(miss) => missed(id, "the Virtual Machine host", miss, Some(KVM_APP)),
    }
}

fn kvm_storage(obs: &Observations) -> F {
    let id = "kvm.storage";
    match &obs.kvm_storage {
        Ok(list) if list.is_empty() => F::new(
            id,
            Status::Warn,
            Evidence::Observed,
            "no volume is added to the Virtual Machine app; a VM needs one",
        )
        .next("add a volume in the Virtual Machine app when one is wanted (a change)"),
        Ok(list) => {
            let free: i64 = list.iter().map(|s| s.available_capacity).sum();
            let names: Vec<&str> = list.iter().map(|s| s.label.as_str()).collect();
            F::new(
                id,
                Status::Pass,
                Evidence::Observed,
                format!(
                    "{} volume(s) for VMs ({}), {} GiB free together",
                    list.len(),
                    names.join(", "),
                    free >> 30
                ),
            )
        }
        Err(miss) => missed(id, "the VM storage", miss, Some(KVM_APP)),
    }
}

fn kvm_capacity(obs: &Observations) -> F {
    let id = "kvm.capacity";
    match &obs.kvm_overview {
        Ok(ov) => {
            let s = &ov.host_stats;
            if s.host_total_mem <= 0 || s.total_used_mem <= 0 || s.total_used_mem > s.host_total_mem
            {
                return F::new(
                    id,
                    Status::Unknown,
                    Evidence::Observed,
                    "UGOS sent missing or inconsistent host memory figures",
                );
            }
            let free = s.host_total_mem - s.total_used_mem;
            let detail = format!(
                "{} of {} GiB host memory free, {} GiB used by VMs",
                free >> 30,
                s.host_total_mem >> 30,
                s.vm_used_mem >> 30
            );
            if free < LOW_MEMORY {
                F::new(id, Status::Warn, Evidence::Observed, detail)
                    .next("a new or larger VM may not start; free memory first")
            } else {
                F::new(id, Status::Pass, Evidence::Observed, detail)
            }
        }
        Err(miss) => missed(id, "the host load", miss, Some(KVM_APP)),
    }
}

/// The format a disk file name implies. It is the name, not the header.
fn disk_format(path: &str) -> &'static str {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    if ext.eq_ignore_ascii_case("qcow2") {
        "qcow2"
    } else if ext.eq_ignore_ascii_case("raw") {
        "raw"
    } else {
        "unknown"
    }
}

/// The KVM volume a file is on, by mount path.
fn volume_of<'a>(path: &str, storage: &'a [StorageInfo]) -> Option<&'a StorageInfo> {
    storage
        .iter()
        .filter(|s| {
            let root = s.path.trim_end_matches('/');
            !root.is_empty()
                && path
                    .strip_prefix(root)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|s| s.path.trim_end_matches('/').len())
}

fn disks_of(vm: &VmRead, storage: Option<&[StorageInfo]>) -> Vec<VmDiskInventory> {
    let Ok(detail) = &vm.detail else {
        return Vec::new();
    };
    detail
        .dists
        .iter()
        .map(|d| VmDiskInventory {
            dev: d.dev.clone(),
            bus: d.bus.clone(),
            size_kib: d.size,
            format: disk_format(&d.path).into(),
            volume: storage.map(|volumes| {
                volume_of(&d.path, volumes).map_or_else(String::new, |s| s.name.clone())
            }),
        })
        .collect()
}

fn vm_inventory(obs: &Observations) -> Vec<VmInventory> {
    let storage = obs.kvm_storage.as_deref().ok();
    obs.vms
        .iter()
        .map(|vm| VmInventory {
            id: vm.id.clone(),
            name: vm.name.clone(),
            status: vm.status.clone(),
            storage: vm.storage.clone(),
            boot: vm
                .detail
                .as_ref()
                .map_or_else(|_| String::new(), |d| d.device.boot_type.clone()),
            disks: disks_of(vm, storage),
        })
        .collect()
}

fn kvm_vm_disks(obs: &Observations, omitted: usize) -> F {
    let mut result = check_disks(obs);
    if omitted > 0 {
        if result.status == Status::Pass {
            result.status = Status::Unknown;
        }
        let _ = write!(
            result.detail,
            "; {omitted} VM(s) omitted by the detail limit"
        );
    }
    result
}

fn check_disks(obs: &Observations) -> F {
    let id = "kvm.vm_disks";
    if let Err(miss) = &obs.kvm_overview {
        return missed(id, "the VM listing", miss, Some(KVM_APP));
    }
    if obs.vms.is_empty() {
        return F::new(
            id,
            Status::NotApplicable,
            Evidence::Observed,
            "there are no VMs",
        );
    }
    let storage = match &obs.kvm_storage {
        Ok(storage) => storage,
        Err(miss) => return missed(id, "the VM storage", miss, Some(KVM_APP)),
    };
    let mut outside = Vec::new();
    let mut unread = Vec::new();
    let mut no_details = 0;
    let mut unknown_format = 0;
    let mut disks = 0;
    for vm in &obs.vms {
        if let Err(miss) = &vm.detail {
            unread.push(missed(
                id,
                &format!("VM details for {}", vm.name),
                miss,
                Some(KVM_APP),
            ));
            continue;
        }
        let inventory = disks_of(vm, Some(storage));
        if inventory.is_empty() {
            no_details += 1;
        }
        for d in inventory {
            disks += 1;
            if d.volume.as_deref() == Some("") {
                outside.push(format!("{} {}", vm.name, d.dev));
            }
            if d.format == "unknown" {
                unknown_format += 1;
            }
        }
    }
    let mut detail = format!(
        "{disks} disk(s) on {} VM(s); format and volume are hints from the file name and mount prefix",
        obs.vms.len() - unread.len()
    );
    if unknown_format > 0 {
        let _ = write!(detail, ", {unknown_format} of unknown format");
    }
    if no_details > 0 {
        let _ = write!(detail, "; {no_details} VM(s) without disk details");
    }
    let status = if no_details > 0 || unknown_format > 0 {
        Status::Unknown
    } else {
        Status::Pass
    };
    let mut result = F::new(id, status, Evidence::Observed, detail);
    if !outside.is_empty() {
        result.status = Status::Warn;
        let _ = write!(
            result.detail,
            "; no matching KVM mount prefix: {}",
            outside.join(", ")
        );
        result = result.next("check where these disks live before moving or removing a volume");
    }
    for failure in unread {
        let _ = write!(result.detail, "; {}", failure.detail);
        if result.status == Status::Pass
            || failure.status == Status::Fail
            || (failure.status == Status::Unavailable && result.status != Status::Fail)
        {
            result.status = failure.status;
        }
        if failure.missing.is_some() {
            result.missing = failure.missing;
        }
        result.next_step = result.next_step.or(failure.next_step);
    }
    result
}

fn docker_engine(obs: &Observations) -> F {
    let id = "docker.engine";
    match &obs.docker_engine {
        Ok(s) if s == "online" => F::new(
            id,
            Status::Pass,
            Evidence::Observed,
            "the Docker engine is online",
        ),
        Ok(s) => F::new(
            id,
            Status::Fail,
            Evidence::Observed,
            format!("the Docker engine reports {s:?}"),
        )
        .next("look at the Docker app in the UGOS web UI"),
        Err(miss) => missed(id, "the Docker engine", miss, Some(DOCKER_APP)),
    }
}

/// Whether SSH is switched on, or why that is not known.
fn ssh_settings(obs: &Observations) -> Read<&crate::types::hw::Terminal> {
    let terminal = obs.terminal.as_ref().map_err(Clone::clone)?;
    match terminal.ssh.enable {
        1 | 2 => Ok(terminal),
        _ => Err(Miss::Other("unknown SSH enable state".into())),
    }
}

fn ssh_service(obs: &Observations) -> F {
    let id = "ssh.service";
    match ssh_settings(obs) {
        Ok(t) if t.ssh.enable == 2 => F::new(id, Status::Pass, Evidence::Observed, "SSH is off"),
        Ok(t) => {
            let lan = t.ssh.permit_lan_access_only == 1;
            let detail = format!(
                "SSH is on, port {}, {}",
                t.ssh.port,
                if lan {
                    "from the local network only"
                } else {
                    "from any network"
                }
            );
            if lan {
                F::new(id, Status::Pass, Evidence::Observed, detail)
            } else {
                F::new(id, Status::Warn, Evidence::Observed, detail).next(
                    "consider limiting SSH to the local network (a change, for the owner to decide)",
                )
            }
        }
        Err(miss) => missed(id, "the SSH settings", &miss, None),
    }
}

/// The SSH checks whose inputs the UGOS API does not expose.
fn ssh_unexposed(obs: &Observations) -> [F; 2] {
    let mk = |id: &'static str, what: &str, next: &str| match ssh_settings(obs) {
        Ok(t) if t.ssh.enable == 2 => {
            F::new(id, Status::NotApplicable, Evidence::Observed, "SSH is off")
        }
        Ok(_) => F::new(
            id,
            Status::Unavailable,
            Evidence::SourceDerived,
            format!("the UGOS API does not expose {what}, and this client has no SSH access"),
        )
        .missing(what.to_owned())
        .next(next.to_owned()),
        Err(miss) => missed(id, "the SSH settings", &miss, None),
    };
    [
        mk(
            "ssh.key_permissions",
            "the modes and owners of the home folder, ~/.ssh and authorized_keys",
            "collect only modes and owners, not file contents, and judge them with \
             ops::doctor::ssh::key_permissions; see docs/diagnostics.md",
        ),
        mk(
            "ssh.access_policy",
            "the sshd configuration, so whether a forced-command policy applies",
            "check the policy where it is kept; do not widen access to read it",
        ),
    ]
}

/// Whether Tailscale shows up among interfaces or services.
fn tailscale_seen(obs: &Observations) -> Read<bool> {
    let is = |s: &str| s.to_ascii_lowercase().contains("tailscale");
    let by_iface = obs
        .ifaces
        .as_ref()
        .map(|list| list.iter().any(|i| is(&i.interface) || is(&i.label)));
    let by_service = obs
        .services
        .as_ref()
        .map(|list| list.iter().any(|s| is(&s.name)));
    match (by_iface, by_service) {
        (Ok(true), _) | (_, Ok(true)) => Ok(true),
        (Ok(false), Ok(false)) => Ok(false),
        (Err(m), _) | (_, Err(m)) => Err(m.clone()),
    }
}

fn tailscale_dns(obs: &Observations) -> F {
    let id = "tailscale.dns";
    match tailscale_seen(obs) {
        Err(miss) => missed(id, "the interfaces and services", &miss, None),
        Ok(false) => F::new(
            id,
            Status::NotApplicable,
            Evidence::Observed,
            "no Tailscale interface or service is visible",
        ),
        Ok(true) => match &obs.net_settings {
            Err(miss) => missed(id, "the DNS settings", miss, None),
            Ok(n) => F::new(
                id,
                Status::Unknown,
                Evidence::Observed,
                format!(
                    "Tailscale is present and UGOS has {} DNS server(s) set; a community note \
                     says Tailscale can take over the resolver of the NAS, which this report \
                     cannot see and has not reproduced",
                    n.general.dns.len()
                ),
            )
            .next(
                "only if names fail to resolve on the NAS, compare its resolver with the UGOS \
                 DNS setting; any change needs the owner's approval and a way back",
            ),
        },
    }
}

fn recovery() -> F {
    F::new(
        "recovery.readiness",
        Status::Unavailable,
        Evidence::SourceDerived,
        "recovery readiness rests on records the API does not hold; a backup existing does \
         not prove it restores",
    )
    .missing("owner-kept records of a tested restore and of console access")
    .next("go through the recovery checklist in docs/diagnostics.md; it starts nothing")
}

fn capabilities(obs: &Observations) -> Vec<Capability> {
    let read = |name: &str, r: Result<(), &Miss>, app: Option<&str>| {
        let (support, basis, prerequisite) = match r {
            Ok(()) => (
                Support::Supported,
                "the read answered in this run".to_owned(),
                None,
            ),
            Err(Miss::AppMissing) => (
                Support::Unsupported,
                "UGOS says the app is not installed".to_owned(),
                app.map(str::to_owned),
            ),
            Err(Miss::Denied) => (
                Support::Unknown,
                "UGOS refused the read to this account".to_owned(),
                Some(ADMIN.to_owned()),
            ),
            Err(Miss::AppFailing(m) | Miss::Other(m)) => {
                (Support::Unknown, format!("the read failed: {m}"), None)
            }
        };
        Capability {
            name: name.into(),
            support,
            evidence: Evidence::Observed,
            basis,
            prerequisite,
        }
    };
    let not_probed = |name: &str, app: &str| Capability {
        name: name.into(),
        support: Support::Unknown,
        evidence: Evidence::SourceDerived,
        basis: "not probed: the report sends no writes, and a read that works does not \
                show that a change is allowed"
            .into(),
        prerequisite: Some(format!(
            "{ADMIN}, {app}, and something disposable to try it on"
        )),
    };
    let running = obs
        .kvm_overview
        .as_ref()
        .map(|ov| ov.vm_list.iter().any(|v| v.status == "running"));
    let run_vm = match (&obs.kvm_host, running) {
        (Err(Miss::AppMissing), _) => Capability {
            name: "kvm.run_vm".into(),
            support: Support::Unsupported,
            evidence: Evidence::Observed,
            basis: "UGOS says the Virtual Machine app is not installed".into(),
            prerequisite: Some(KVM_APP.into()),
        },
        (_, Ok(true)) => Capability {
            name: "kvm.run_vm".into(),
            support: Support::Supported,
            evidence: Evidence::Observed,
            basis: "a VM is running, so this host runs guests".into(),
            prerequisite: None,
        },
        _ => Capability {
            name: "kvm.run_vm".into(),
            support: Support::Unknown,
            evidence: Evidence::Observed,
            basis: "no VM is seen running; the app answering does not show a guest can start"
                .into(),
            prerequisite: Some("a VM seen running on this host".into()),
        },
    };
    vec![
        read("system.read", obs.machine.as_ref().map(|_| ()), None),
        read("kvm.read", obs.kvm_host.as_ref().map(|_| ()), Some(KVM_APP)),
        run_vm,
        not_probed("kvm.change", KVM_APP),
        read(
            "docker.read",
            obs.docker_engine.as_ref().map(|_| ()),
            Some(DOCKER_APP),
        ),
        not_probed("docker.change", DOCKER_APP),
        read("ssh.settings_read", obs.terminal.as_ref().map(|_| ()), None),
        Capability {
            name: "ssh.file_metadata".into(),
            support: Support::Unsupported,
            evidence: Evidence::SourceDerived,
            basis: "the UGOS API has no call for file modes in home folders, and this client \
                    has no SSH access by design"
                .into(),
            prerequisite: Some("modes and owners collected by a person on the NAS".into()),
        },
    ]
}
