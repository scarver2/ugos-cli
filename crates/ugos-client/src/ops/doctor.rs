//! A read-only diagnostic report: what this NAS is, what is known to work on
//! it, and which checks could not run and why.
//!
//! The report reads only, through calls the other commands already make, and
//! [`READS`] lists every one of them; a test holds the gathering to that list.
//! It never writes, restarts, installs, repairs a permission or changes the
//! network. A suggested next step is advice for a person to weigh.
//!
//! Gathering and judging are apart: [`gather`] makes the calls and keeps each
//! answer or the reason there was none, and [`evaluate`] turns that into the
//! report without any I/O, so every case can be tested from fixtures.
//!
//! The client speaks only the UGOS HTTP API. Checks that need what the API
//! does not expose, such as the file modes OpenSSH looks at, say
//! `unavailable` rather than guess, and [`ssh::key_permissions`] judges such
//! metadata when a person collected it some other way.

mod evaluate;
mod models;
pub mod ssh;

#[cfg(test)]
mod tests;

pub use evaluate::evaluate;

use crate::api::docker::DockerApi;
use crate::api::kvm::KvmApi;
use crate::api::net::NetApi;
use crate::api::system::SystemApi;
use crate::client::UgosClient;
use crate::error::UgosError;
use crate::types::doctor::Report;
use crate::types::hw::Terminal;
use crate::types::kvm::{HostInfo, Overview, StorageInfo, VmDetail};
use crate::types::net::{Iface, NetSettings};
use crate::types::system::MachineInfo;
use crate::types::update::ServicePorts;

/// Every endpoint the report reads, and nothing else. All are GET requests
/// that the read commands of `ugos-cli` already send.
pub const READS: [&str; 10] = [
    "sysinfo/machine/common",
    "kvm/manager/ShowNativeInfo",
    "kvm/manager/ShowOverview",
    "kvm/storage/ShowLocalStorageList",
    "kvm/manager/ShowLocalVirtualMachine",
    "docker/view/GetEngineStatus",
    "terminal/get",
    "network/iface/list",
    "network/general/get",
    "sysinfo/collect/getInfo",
];

/// The most virtual machines whose detail is read, so that a NAS with many
/// does not turn one report into hundreds of requests.
pub const MAX_VM_DETAILS: usize = 32;

/// Why a read gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Miss {
    /// The account may not read it (UGOS code 1008).
    Denied,
    /// The app behind it is not installed (UGOS code 9404).
    AppMissing,
    /// The app is installed and its service answered with an error (9405).
    AppFailing(String),
    /// Anything else, in words.
    Other(String),
}

impl From<UgosError> for Miss {
    fn from(e: UgosError) -> Self {
        match e {
            UgosError::Api { code: 1008, .. } => Self::Denied,
            UgosError::AppNotFound(_) => Self::AppMissing,
            UgosError::AppServiceError(_) => Self::AppFailing("app service failed".into()),
            _ => Self::Other("diagnostic read failed".into()),
        }
    }
}

/// An answer, or why there was none.
pub type Read<T> = Result<T, Miss>;

/// The detail of one virtual machine, or why it could not be read.
#[derive(Debug, Clone)]
pub struct VmRead {
    /// The UUID.
    pub id: String,
    /// The display name.
    pub name: String,
    /// `running`, `shutoff`, ...
    pub status: String,
    /// The storage volume the listing names.
    pub storage: String,
    /// The detail.
    pub detail: Read<VmDetail>,
}

/// Everything the report reads, as it came.
#[derive(Debug, Clone)]
pub struct Observations {
    /// Model, firmware and hardware.
    pub machine: Read<MachineInfo>,
    /// Host figures of the KVM app.
    pub kvm_host: Read<HostInfo>,
    /// Host load and the VM listing.
    pub kvm_overview: Read<Overview>,
    /// The volumes added to KVM.
    pub kvm_storage: Read<Vec<StorageInfo>>,
    /// The detail of each VM, up to [`MAX_VM_DETAILS`].
    pub vms: Vec<VmRead>,
    /// The state of the Docker engine.
    pub docker_engine: Read<String>,
    /// The SSH and Telnet settings.
    pub terminal: Read<Terminal>,
    /// The network interfaces.
    pub ifaces: Read<Vec<Iface>>,
    /// DNS and gateways.
    pub net_settings: Read<NetSettings>,
    /// Services and applications with their ports.
    pub services: Read<Vec<ServicePorts>>,
}

/// Make the reads. A read that fails is kept as a [`Miss`]; gathering
/// itself does not fail.
pub async fn gather(client: &UgosClient) -> Observations {
    gather_scoped(client, None).await
}

/// Limit VM observations before issuing any individual detail requests.
/// Host-level checks are still collected for the whole NAS.
async fn gather_scoped(
    client: &UgosClient,
    scope: Option<&std::collections::BTreeMap<String, String>>,
) -> Observations {
    let budget = if scope.is_some() {
        super::ReportBudget::guarded()
    } else {
        super::ReportBudget::default()
    };
    let machine = budget.read(client.machine_info()).await.map_err(Miss::from);
    let kvm_host = budget.read(client.host_info()).await.map_err(Miss::from);
    let mut kvm_overview = budget.read(client.overview()).await.map_err(Miss::from);
    if let (Ok(overview), Some(allowed)) = (&mut kvm_overview, scope) {
        let mut counts = std::collections::BTreeMap::new();
        for vm in &overview.vm_list {
            *counts.entry(vm.vir_name.clone()).or_insert(0_usize) += 1;
        }
        overview.vm_list.retain(|vm| {
            allowed.contains_key(&vm.vir_name) && counts.get(&vm.vir_name) == Some(&1)
        });
    }
    let kvm_storage = budget.read(client.storage_list()).await.map_err(Miss::from);
    let mut vms = Vec::new();
    if let Ok(overview) = &kvm_overview {
        for vm in overview.vm_list.iter().take(MAX_VM_DETAILS) {
            // Straight to the detail by UUID: `vm_show` would list every VM
            // again to resolve the name.
            let detail = budget
                .read(client.get_with_params::<VmDetail>(
                    "kvm/manager/ShowLocalVirtualMachine",
                    &[("name", &vm.vir_name)],
                ))
                .await
                .map_err(Miss::from);
            vms.push(VmRead {
                id: vm.vir_name.clone(),
                name: vm.vir_display_name.clone(),
                status: vm.status.clone(),
                storage: vm.storage_name.clone(),
                detail,
            });
        }
    }
    let docker_engine = budget
        .read(client.docker_engine_status())
        .await
        .map_err(Miss::from);
    let terminal = budget
        .read(super::hw::terminal::terminal(client))
        .await
        .map_err(Miss::from);
    let ifaces = budget.read(client.net_ifaces()).await.map_err(Miss::from);
    let net_settings = budget.read(client.net_settings()).await.map_err(Miss::from);
    let services = budget
        .read(super::update::about::ports(client))
        .await
        .map_err(Miss::from);
    Observations {
        machine,
        kvm_host,
        kvm_overview,
        kvm_storage,
        vms,
        docker_engine,
        terminal,
        ifaces,
        net_settings,
        services,
    }
}

/// Read what the checks need and judge it. `now` is Unix seconds and stamps
/// every finding.
pub async fn report(client: &UgosClient, now: i64) -> Report {
    evaluate(&gather(client).await, now)
}

/// Gather details only for uniquely identified VMs in the guard's ownership
/// map. Canonical labels replace NAS IDs and display names before evaluation.
pub async fn scoped_report(
    client: &UgosClient,
    now: i64,
    scope: &std::collections::BTreeMap<String, String>,
) -> Report {
    let mut observations = gather_scoped(client, Some(scope)).await;
    for vm in &mut observations.vms {
        if let Some(name) = scope.get(&vm.id) {
            vm.id.clone_from(name);
            vm.name.clone_from(name);
        }
    }
    let mut report = evaluate(&observations, now);
    if observations.vms.is_empty()
        && observations.kvm_overview.is_ok()
        && let Some(finding) = report.findings.iter_mut().find(|f| f.id == "kvm.vm_disks")
    {
        finding.detail = "no VM details are visible in this request's scope".into();
    }
    report
}
