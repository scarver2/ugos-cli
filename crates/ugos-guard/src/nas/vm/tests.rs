#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unused_async_trait_impl,
    clippy::significant_drop_tightening,
    clippy::needless_pass_by_value,
    clippy::assert_is_empty
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Mutex;

use serde_json::{Value, json};
use ugos_client::api::kvm::MemoryStatus;
use ugos_client::types::kvm::{ImageInfo, NetworkSummary, Snapshot, VmDetail, VmSummary};

use super::{Hypervisor, VmConfig, identity, quota, run, spec};
use crate::audit::AuditLog;
use crate::backend::{Backend, Context, Done};
use crate::executor::{Executor, NoGrants, Outcome};
use crate::id::{CanonicalId, ResourceKind, ResourceRef};
use crate::ownership::{Managed, Ownership};
use crate::policy::Policy;
use crate::principal::{IdentityMap, Principal, Role, TransportIdentity};
use crate::refusal::{Refusal, RefusalCode};

// ── A scripted NAS ──────────────────────────────────────────────────

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
enum CreateCase {
    #[default]
    Normal,
    Error,
    Empty,
    Foreign,
    Unreadable,
}

/// How a `snapshot` or `revert` ends.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum End {
    #[default]
    Known,
    /// It acts, but the answer is lost.
    Lost,
    /// A revert answers before the snapshot it takes first is there.
    Late,
}

#[derive(Default)]
struct State {
    vms: Vec<VmSummary>,
    snapshots: BTreeMap<String, Vec<Snapshot>>,
    networks: Vec<NetworkSummary>,
    images: Vec<ImageInfo>,
    memory: Option<MemoryStatus>,
    created: Vec<VmDetail>,
    calls: Vec<String>,
    next: u32,
    create_case: CreateCase,
    /// `stop` is accepted but the VM keeps running.
    stop_ignored: bool,
    delete_fails: bool,
    fail_after_delete: bool,
    snapshots_end: End,
}

#[derive(Default)]
struct FakeNas(Mutex<State>);

fn summary(name: &str, display: &str, status: &str) -> VmSummary {
    serde_json::from_value(json!({
        "virName": name,
        "virDisplayName": display,
        "status": status,
    }))
    .unwrap()
}

impl FakeNas {
    fn standard() -> Self {
        let s = State {
            networks: vec![
                serde_json::from_value(json!({
                    "networkName": "vnet-lab", "networkUUID": "n-1",
                    "networkLabel": "LAB", "networkValid": true,
                    "networkType": "bridge", "networkMode": "", "interfaceName": "eth9",
                    "virtualDisplayNames": [], "systemNetwork": false
                }))
                .unwrap(),
            ],
            images: vec![
                serde_json::from_value(json!({
                    "id": 1, "fileName": "lab-linux.iso", "imageName": "lab-linux",
                    "fileSize": 1024, "progress": 0, "state": "completed",
                    "imageType": "iso", "path": "/volume9/kvm/iso/lab-linux.iso"
                }))
                .unwrap(),
            ],
            memory: Some(MemoryStatus::Fits),
            ..State::default()
        };
        Self(Mutex::new(s))
    }

    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.0.lock().unwrap())
    }

    fn call(&self, c: impl Into<String>) {
        self.with(|s| s.calls.push(c.into()));
    }

    fn mutations(&self) -> Vec<String> {
        self.with(|s| {
            s.calls
                .iter()
                .filter(|c| !c.starts_with("read"))
                .cloned()
                .collect()
        })
    }
}

impl Hypervisor for FakeNas {
    async fn vms(&self) -> Result<Vec<VmSummary>, Refusal> {
        self.call("read vms");
        if self.with(|s| s.create_case == CreateCase::Unreadable && !s.created.is_empty()) {
            return Err(Refusal::new(
                RefusalCode::BackendError,
                "readback unavailable",
            ));
        }
        Ok(self.with(|s| s.vms.clone()))
    }
    async fn name_taken(&self, display: &str) -> Result<bool, Refusal> {
        self.call("read name");
        Ok(self.with(|s| {
            s.vms
                .iter()
                .any(|v| v.vir_display_name.eq_ignore_ascii_case(display))
        }))
    }
    async fn networks(&self) -> Result<Vec<NetworkSummary>, Refusal> {
        self.call("read networks");
        Ok(self.with(|s| s.networks.clone()))
    }
    async fn images(&self) -> Result<Vec<ImageInfo>, Refusal> {
        self.call("read images");
        Ok(self.with(|s| s.images.clone()))
    }
    async fn memory(&self, _bytes: i64) -> Result<MemoryStatus, Refusal> {
        self.call("read memory");
        Ok(self.with(|s| s.memory.unwrap_or(MemoryStatus::Fits)))
    }
    async fn create(&self, spec: &VmDetail) -> Result<String, Refusal> {
        self.call(format!("create {}", spec.virtual_machine_display_name));
        self.with(|s| {
            s.next += 1;
            let name = format!("uuid-{}", s.next);
            s.created.push(spec.clone());
            s.vms.push(summary(
                if matches!(
                    s.create_case,
                    CreateCase::Error | CreateCase::Empty | CreateCase::Foreign
                ) {
                    "foreign-id"
                } else {
                    &name
                },
                &spec.virtual_machine_display_name,
                "shutoff",
            ));
            if s.create_case == CreateCase::Error {
                return Err(Refusal::new(
                    RefusalCode::BackendError,
                    "the NAS failed: 3000",
                ));
            }
            if s.create_case == CreateCase::Empty {
                return Ok(String::new());
            }
            Ok(name)
        })
    }
    async fn start(&self, target: &VmSummary) -> Result<(), Refusal> {
        let vm = target.vir_name.as_str();
        self.call(format!("start {vm}"));
        self.with(|s| set_status(s, vm, "running"))
    }
    async fn stop(&self, target: &VmSummary, force: bool) -> Result<(), Refusal> {
        let vm = target.vir_name.as_str();
        self.call(format!("stop {vm} force={force}"));
        self.with(|s| {
            if s.stop_ignored {
                Ok(())
            } else {
                set_status(s, vm, "shutoff")
            }
        })
    }
    async fn delete(&self, target: &VmSummary) -> Result<(), Refusal> {
        let vm = target.vir_name.as_str();
        self.call(format!("delete {vm}"));
        if self.with(|s| s.delete_fails) {
            return Err(Refusal::new(RefusalCode::BackendError, "delete failed"));
        }
        self.with(|s| {
            s.vms.retain(|v| v.vir_name != vm);
            let _ = s.snapshots.remove(vm);
            if s.fail_after_delete {
                s.create_case = CreateCase::Unreadable;
            }
        });
        Ok(())
    }
    async fn snapshots(&self, vm: &str) -> Result<Vec<Snapshot>, Refusal> {
        self.call("read snapshots");
        Ok(self.with(|s| s.snapshots.get(vm).cloned().unwrap_or_default()))
    }
    async fn snapshot(&self, target: &VmSummary) -> Result<String, Refusal> {
        let vm = target.vir_name.as_str();
        self.call(format!("snapshot {vm}"));
        let display = self.add_snapshot(vm);
        self.answer(display)
    }
    async fn revert(&self, vm: &str, snapshot: &str, first: bool) -> Result<(), Refusal> {
        self.call(format!("revert {vm} {snapshot} first={first}"));
        if first && !self.with(|s| s.snapshots_end == End::Late) {
            let _ = self.add_snapshot(vm);
        }
        self.answer(())
    }
}

impl FakeNas {
    fn answer<T>(&self, value: T) -> Result<T, Refusal> {
        if self.with(|s| s.snapshots_end == End::Lost) {
            return Err(Refusal::new(RefusalCode::BackendError, "no answer"));
        }
        Ok(value)
    }

    fn add_snapshot(&self, vm: &str) -> String {
        self.with(|s| {
            s.next += 1;
            let name = format!("{vm}_{}", 1_700_000_000 + s.next);
            let display = format!("2026-08-18 08:40:{:02}", s.next);
            let snap: Snapshot =
                serde_json::from_value(json!({"name": name, "virName": vm, "displayName":display}))
                    .unwrap();
            s.snapshots.entry(vm.to_owned()).or_default().push(snap);
            display
        })
    }
}

fn set_status(s: &mut State, vm: &str, status: &str) -> Result<(), Refusal> {
    let v = s
        .vms
        .iter_mut()
        .find(|v| v.vir_name == vm)
        .ok_or_else(|| Refusal::new(RefusalCode::BackendError, "no such VM"))?;
    status.clone_into(&mut v.status);
    Ok(())
}

// ── Configuration ───────────────────────────────────────────────────

fn config() -> VmConfig {
    serde_json::from_value(json!({
        "enabled": true,
        "templates": {
            "lab-small": {
                "source": {"image": "lab-linux"},
                "arch": "x86_64",
                "system_type": "linux",
                "vcpus": 2, "memory_mib": 2048, "disk_gib": 20,
                "network": "vnet-lab",
                "storage": "volume9",
                "provenance": "synthetic test template approved by the owner"
            }
        },
        "quotas": {
            "worker-a": {"max_vms": 2, "max_vcpus": 4, "max_memory_mib": 4096, "max_disk_gib": 40},
            "worker-b": {"max_vms": 2, "max_vcpus": 4, "max_memory_mib": 4096, "max_disk_gib": 40}
        }
    }))
    .unwrap()
}

fn id(s: &str) -> CanonicalId {
    CanonicalId::parse(s).unwrap()
}

fn block<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

// ── The guard with this module as its backend ───────────────────────

struct Guard {
    nas: FakeNas,
    config: VmConfig,
    /// Whether the NAS has room right before a call is sent.
    roomy: bool,
}

impl Backend for Guard {
    async fn reserve(
        &self,
        _: &crate::request::Request,
        _: &Ownership,
    ) -> Result<Option<crate::capacity::Reservation>, Refusal> {
        Ok(None)
    }

    async fn exists(&self, resource: &ResourceRef) -> Result<bool, Refusal> {
        super::ops::exists(&self.nas, &self.config, &resource.id).await
    }
    async fn execute(&self, ctx: Context<'_>) -> Result<Done, Refusal> {
        let ctx = Context {
            headroom: self.roomy.then_some(&crate::backend::Roomy as _),
            ..ctx
        };
        run(&self.nas, &self.config, ctx).await
    }
}

fn executor(nas: FakeNas, config: VmConfig) -> Executor<Guard> {
    let mut identities = IdentityMap::default();
    for (key, name) in [("key-a", "worker-a"), ("key-b", "worker-b")] {
        let p = Principal {
            id: id(name),
            roles: std::iter::once(Role::ResourceManager).collect(),
        };
        let _ = identities.principals.insert(key.into(), p);
    }
    Executor {
        identities,
        policy: Policy::default(),
        ownership: Ownership::default(),
        ownership_file: None,
        audit: AuditLog::in_memory(),
        backend: Guard {
            nas,
            config,
            roomy: true,
        },
        grants: NoGrants,
        now: || 1_700_000_000,
    }
}

static NEXT_RID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn send(ex: &mut Executor<Guard>, key: &str, vm: &str, op: Value) -> Outcome {
    let n = NEXT_RID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let body = json!({
        "schema": 1,
        "request_id": format!("r-{n}"),
        "resource": {"kind": "vm", "id": vm},
        "op": op,
    })
    .to_string();
    block(ex.handle(&TransportIdentity(key.into()), &body)).outcome
}

fn create(ex: &mut Executor<Guard>, key: &str, vm: &str) -> Outcome {
    send(
        ex,
        key,
        vm,
        json!({"action": "vm.create", "params": {"template": "lab-small"}}),
    )
}

fn code(o: &Outcome) -> Option<RefusalCode> {
    match o {
        Outcome::Refused { refusal } | Outcome::Failed { refusal } => Some(refusal.code),
        Outcome::Ok { .. } => None,
    }
}

fn ok(o: &Outcome) -> &Value {
    match o {
        Outcome::Ok { result } => result,
        other => panic!("expected ok, got {other:?}"),
    }
}

fn vm_ref(s: &str) -> ResourceRef {
    ResourceRef::new(ResourceKind::Vm, id(s))
}

// ── Lifecycle through the executor ──────────────────────────────────

#[test]
fn nothing_that_grows_is_sent_without_room_at_the_last_moment() {
    let mut ex = executor(FakeNas::standard(), config());
    ex.backend.roomy = false;
    let out = create(&mut ex, "key-a", "lab-1");
    assert_eq!(code(&out), Some(RefusalCode::BackendError));
    assert_eq!(ex.backend.nas.mutations(), Vec::<String>::new());
    // Known not to have been sent, so nothing is left to reconcile.
    assert_eq!(ex.ownership, Ownership::default());

    ex.backend.roomy = true;
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));
    let snap = send(&mut ex, "key-a", "lab-1", json!({"action": "vm.snapshot"}));
    let snap = ok(&snap)["snapshot"].clone();
    let (sent, before) = (ex.backend.nas.mutations(), ex.ownership.clone());
    ex.backend.roomy = false;
    for op in [
        json!({"action": "vm.start"}),
        json!({"action": "vm.snapshot"}),
        json!({"action": "vm.revert", "params": {"snapshot": snap}}),
    ] {
        let out = send(&mut ex, "key-a", "lab-1", op.clone());
        assert_eq!(code(&out), Some(RefusalCode::BackendError), "{op}");
        assert!(format!("{out:?}").contains("headroom"), "{op}: {out:?}");
        assert_eq!(ex.backend.nas.mutations(), sent, "{op}");
        assert_eq!(ex.ownership, before, "{op}");
    }
    // Making room is still possible.
    let _ = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.retire"}),
    ));
}

#[test]
fn full_lifecycle_records_and_forgets_the_vm() {
    let mut ex = executor(FakeNas::standard(), config());

    let r = create(&mut ex, "key-a", "lab-1");
    let res = ok(&r).clone();
    assert_eq!(res["backend_id"], "uuid-1");
    assert_eq!(res["display_name"], "guard-lab-1");
    assert_eq!(res["template"], "lab-small");
    assert!(res["provenance"].as_str().unwrap().contains("approved"));
    let m = ex.ownership.get(&vm_ref("lab-1")).unwrap();
    assert_eq!(m.backend_id.as_deref(), Some("uuid-1"));
    assert_eq!(m.owner, id("worker-a"));

    let _ = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.start"}),
    ));
    let snap = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.snapshot"}),
    ))["snapshot"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(snap.starts_with("uuid-1_"));
    let _ = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.revert", "params": {"snapshot": snap}}),
    ));
    let _ = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.stop", "params": {"force": false}}),
    ));
    let _ = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.start"}),
    ));
    let res = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.retire"}),
    ))
    .clone();
    assert_eq!(res["stopped_first"], true);

    assert!(ex.ownership.get(&vm_ref("lab-1")).is_none());
    assert!(ex.backend.nas.with(|s| s.vms.is_empty()));
    assert_eq!(
        ex.backend.nas.mutations(),
        [
            "create guard-lab-1",
            "start uuid-1",
            "snapshot uuid-1",
            format!("revert uuid-1 {snap} first=true").as_str(),
            "stop uuid-1 force=false",
            "start uuid-1",
            "stop uuid-1 force=true",
            "delete uuid-1",
        ]
    );
}

#[test]
fn every_call_addresses_the_internal_name() {
    let mut ex = executor(FakeNas::standard(), config());
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));
    let _ = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.start"}),
    ));
    for c in ex.backend.nas.mutations().iter().skip(1) {
        assert!(c.contains("uuid-1"), "{c}");
        assert!(!c.contains("guard-lab-1"), "{c}");
    }
}

#[test]
fn unknown_template_is_refused_and_nothing_is_created() {
    let mut ex = executor(FakeNas::standard(), config());
    let r = send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.create", "params": {"template": "lab-huge"}}),
    );
    assert_eq!(code(&r), Some(RefusalCode::ForbiddenParameter));
    assert!(ex.ownership.managed.is_empty());
    assert!(ex.backend.nas.mutations().is_empty());
}

#[test]
fn request_cannot_carry_images_host_settings_or_devices() {
    let mut ex = executor(FakeNas::standard(), config());
    for params in [
        json!({"template": "lab-small", "image": "/volume1/other.iso"}),
        json!({"template": "lab-small", "memory_mib": 65536}),
        json!({"template": "lab-small", "usb_devices": [{"vendorID": "0x1"}]}),
        json!({"template": "lab-small", "pci_passthrough": ["0000:01:00.0"]}),
        json!({"template": "lab-small", "cpu_mode": "host-passthrough"}),
        json!({"template": "lab-small", "disks": [{"path": "/volume1/x.qcow2"}]}),
        json!({"template": "lab-small", "storage": "volume1"}),
        json!({"template": "../lab-small"}),
        json!({"template": "/volume1/iso/x.iso"}),
    ] {
        let r = send(
            &mut ex,
            "key-a",
            "lab-1",
            json!({"action": "vm.create", "params": params}),
        );
        assert_eq!(code(&r), Some(RefusalCode::InvalidRequest), "{params}");
    }
    assert!(ex.backend.nas.with(|s| s.calls.is_empty()));
}

#[test]
fn foreign_and_unknown_vms_are_denied() {
    let nas = FakeNas::standard();
    // An unmanaged VM that merely looks like a guard VM.
    nas.with(|s| s.vms.push(summary("uuid-x", "guard-lab-9", "running")));
    let mut ex = executor(nas, config());
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));

    for op in [
        json!({"action": "vm.start"}),
        json!({"action": "vm.stop", "params": {"force": true}}),
        json!({"action": "vm.snapshot"}),
        json!({"action": "vm.retire"}),
    ] {
        let r = send(&mut ex, "key-b", "lab-1", op.clone());
        assert_eq!(code(&r), Some(RefusalCode::ForeignResource), "{op}");
        let r = send(&mut ex, "key-a", "lab-9", op.clone());
        assert_eq!(code(&r), Some(RefusalCode::Unmanaged), "{op}");
    }
    // A create over the look-alike is refused, not adopted.
    let r = create(&mut ex, "key-a", "lab-9");
    assert_eq!(code(&r), Some(RefusalCode::AlreadyExists));
    assert_eq!(ex.backend.nas.mutations(), ["create guard-lab-1"]);
}

#[test]
fn quota_is_enforced_from_the_record() {
    let mut ex = executor(FakeNas::standard(), config());
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));
    let _ = ok(&create(&mut ex, "key-a", "lab-2"));
    let r = create(&mut ex, "key-a", "lab-3");
    assert_eq!(code(&r), Some(RefusalCode::QuotaExceeded));
    // Another principal's quota is separate.
    let _ = ok(&create(&mut ex, "key-b", "lab-4"));
    // Retiring frees room.
    let _ = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.retire"}),
    ));
    let _ = ok(&create(&mut ex, "key-a", "lab-3"));
}

#[test]
fn smaller_template_does_not_reduce_existing_quota() {
    let mut ex = executor(FakeNas::standard(), config());
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));
    ex.ownership = serde_json::from_value(serde_json::to_value(&ex.ownership).unwrap()).unwrap();
    ex.backend
        .config
        .templates
        .get_mut(&id("lab-small"))
        .unwrap()
        .memory_mib = 1024;
    ex.backend
        .config
        .quotas
        .get_mut(&id("worker-a"))
        .unwrap()
        .max_memory_mib = 2048;
    assert_eq!(
        code(&create(&mut ex, "key-a", "lab-2")),
        Some(RefusalCode::QuotaExceeded)
    );
}

#[test]
fn spec_field_names_in_values_are_allowed() {
    let mut ex = executor(FakeNas::standard(), config());
    let _ = ok(&create(&mut ex, "key-a", "cpuMode"));
}

#[test]
fn host_memory_is_checked() {
    let nas = FakeNas::standard();
    nas.with(|s| s.memory = Some(MemoryStatus::Tight));
    let mut ex = executor(nas, config());
    assert_eq!(
        code(&create(&mut ex, "key-a", "lab-1")),
        Some(RefusalCode::QuotaExceeded)
    );
    assert!(ex.backend.nas.mutations().is_empty());
}

#[test]
fn raced_deletion_or_replacement_is_a_conflict() {
    let mut ex = executor(FakeNas::standard(), config());
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));

    // Deleted in the web UI and recreated under the same display name.
    ex.backend.nas.with(|s| {
        s.vms.clear();
        s.vms.push(summary("uuid-other", "guard-lab-1", "shutoff"));
    });
    for op in [
        json!({"action": "vm.start"}),
        json!({"action": "vm.snapshot"}),
        json!({"action": "vm.retire"}),
    ] {
        let r = send(&mut ex, "key-a", "lab-1", op.clone());
        assert_eq!(code(&r), Some(RefusalCode::Conflict), "{op}");
    }
    // Renamed.
    ex.backend.nas.with(|s| {
        s.vms.clear();
        s.vms.push(summary("uuid-1", "something-else", "shutoff"));
    });
    let r = send(&mut ex, "key-a", "lab-1", json!({"action": "vm.start"}));
    assert_eq!(code(&r), Some(RefusalCode::Conflict));
    // A second VM displayed as our UUID would make name resolution ambiguous.
    ex.backend.nas.with(|s| {
        s.vms.clear();
        s.vms.push(summary("uuid-9", "UUID-1", "shutoff"));
        s.vms.push(summary("uuid-1", "guard-lab-1", "shutoff"));
    });
    let r = send(&mut ex, "key-a", "lab-1", json!({"action": "vm.retire"}));
    assert_eq!(code(&r), Some(RefusalCode::Conflict));

    // Nothing was touched, and the record is kept for a person to resolve.
    assert_eq!(ex.backend.nas.mutations(), ["create guard-lab-1"]);
    assert!(ex.ownership.get(&vm_ref("lab-1")).is_some());
}

#[test]
fn snapshot_of_another_vm_cannot_be_restored() {
    let mut ex = executor(FakeNas::standard(), config());
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));
    let _ = ok(&create(&mut ex, "key-a", "lab-2"));
    let other = ok(&send(
        &mut ex,
        "key-a",
        "lab-2",
        json!({"action": "vm.snapshot"}),
    ))["snapshot"]
        .as_str()
        .unwrap()
        .to_owned();
    // Even if the NAS listed it under the wrong VM.
    ex.backend.nas.with(|s| {
        let snap = s.snapshots["uuid-2"][0].clone();
        s.snapshots.entry("uuid-1".into()).or_default().push(snap);
    });
    let r = send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.revert", "params": {"snapshot": other}}),
    );
    assert_eq!(code(&r), Some(RefusalCode::ForeignResource));
    let r = send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.revert", "params": {"snapshot": "uuid-1_0"}}),
    );
    assert_eq!(code(&r), Some(RefusalCode::ForeignResource));
    assert!(
        !ex.backend
            .nas
            .mutations()
            .iter()
            .any(|c| c.starts_with("revert"))
    );
}

#[test]
fn snapshots_are_limited_per_vm() {
    let mut cfg = config();
    cfg.max_snapshots_per_vm = 1;
    let mut ex = executor(FakeNas::standard(), cfg);
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));
    let snap = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.snapshot"}),
    ))["snapshot"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = send(&mut ex, "key-a", "lab-1", json!({"action": "vm.snapshot"}));
    assert_eq!(code(&r), Some(RefusalCode::QuotaExceeded));
    // The snapshot a revert takes first also needs room.
    let r = send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.revert", "params": {"snapshot": snap}}),
    );
    assert_eq!(code(&r), Some(RefusalCode::QuotaExceeded));
}

#[test]
fn an_unsettled_snapshot_or_revert_closes_the_vm() {
    let snapshot = || json!({"action": "vm.snapshot"});
    for (what, end) in [
        ("vm.snapshot", End::Lost),
        ("vm.revert", End::Lost),
        ("vm.revert", End::Late),
    ] {
        let mut ex = executor(FakeNas::standard(), config());
        let _ = ok(&create(&mut ex, "key-a", "lab-1"));
        let _ = ok(&create(&mut ex, "key-a", "lab-2"));
        let snap = ok(&send(&mut ex, "key-a", "lab-1", snapshot()))["snapshot"].clone();
        let revert = json!({"action": "vm.revert", "params": {"snapshot": snap}});
        assert!(ex.ownership.unsettled_vms.is_empty());
        ex.backend.nas.with(|s| s.snapshots_end = end);
        let op = if what == "vm.revert" {
            revert.clone()
        } else {
            snapshot()
        };
        let out = send(&mut ex, "key-a", "lab-1", op);
        assert!(matches!(out, Outcome::Failed { .. }), "{what}: {out:?}");
        assert!(ex.ownership.unsettled_vms.contains_key(&id("lab-1")));

        // Nothing more reaches this VM, even once the NAS answers again and
        // after the record was read back.
        ex.backend.nas.with(|s| s.snapshots_end = End::Known);
        let saved = serde_json::to_string(&ex.ownership).unwrap();
        ex.ownership = serde_json::from_str(&saved).unwrap();
        let sent = ex.backend.nas.mutations();
        for op in [
            snapshot(),
            revert,
            json!({"action": "vm.start"}),
            json!({"action": "vm.stop", "params": {"force": true}}),
            json!({"action": "vm.retire"}),
        ] {
            let out = send(&mut ex, "key-a", "lab-1", op.clone());
            assert_eq!(code(&out), Some(RefusalCode::Conflict), "{what} {op}");
        }
        assert_eq!(ex.backend.nas.mutations(), sent, "{what}");
        // Another VM is not affected.
        let _ = ok(&send(&mut ex, "key-a", "lab-2", snapshot()));
        assert_eq!(ex.ownership.unsettled_vms.len(), 1);
    }
}

#[test]
fn a_snapshot_refused_before_it_is_sent_leaves_no_mark() {
    let mut cfg = config();
    cfg.max_snapshots_per_vm = 1;
    let mut ex = executor(FakeNas::standard(), cfg);
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));
    let snap = send(&mut ex, "key-a", "lab-1", json!({"action": "vm.snapshot"}));
    let snap = ok(&snap)["snapshot"].clone();
    let before = ex.ownership.clone();
    for op in [
        json!({"action": "vm.snapshot"}),
        json!({"action": "vm.revert", "params": {"snapshot": snap}}),
    ] {
        let out = send(&mut ex, "key-a", "lab-1", op);
        assert_eq!(code(&out), Some(RefusalCode::QuotaExceeded));
        assert_eq!(ex.ownership, before);
    }
    let _ = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.retire"}),
    ));
}

#[test]
fn uncertain_create_never_deletes_or_adopts_by_display_name() {
    for case in [
        CreateCase::Error,
        CreateCase::Empty,
        CreateCase::Foreign,
        CreateCase::Unreadable,
    ] {
        let nas = FakeNas::standard();
        nas.with(|s| s.create_case = case);
        let mut ex = executor(nas, config());
        let r = create(&mut ex, "key-a", "lab-1");
        assert!(matches!(r, Outcome::Failed { .. }), "{case:?}");
        assert!(
            ex.ownership
                .get(&vm_ref("lab-1"))
                .unwrap()
                .backend_id
                .is_none()
        );
        assert!(code(&create(&mut ex, "key-a", "lab-1")).is_some());
        let retire = send(&mut ex, "key-a", "lab-1", json!({"action":"vm.retire"}));
        assert_eq!(code(&retire), Some(RefusalCode::Conflict));
        assert_eq!(ex.backend.nas.mutations(), ["create guard-lab-1"]);
        assert_eq!(ex.backend.nas.with(|s| s.vms.len()), 1);
    }
}

#[test]
fn retirement_recovers_after_lost_readback_without_deleting_a_replacement() {
    let mut ex = executor(FakeNas::standard(), config());
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));
    ex.backend.nas.with(|s| s.fail_after_delete = true);
    let r = send(&mut ex, "key-a", "lab-1", json!({"action":"vm.retire"}));
    assert_eq!(code(&r), Some(RefusalCode::BackendError));
    ex.ownership = serde_json::from_value(serde_json::to_value(&ex.ownership).unwrap()).unwrap();
    ex.backend.nas.with(|s| {
        s.create_case = CreateCase::Normal;
        s.vms.push(summary("foreign", "guard-lab-1", "shutoff"));
    });
    let r = send(&mut ex, "key-a", "lab-1", json!({"action":"vm.retire"}));
    assert_eq!(ok(&r)["reconciled_absence"], true);
    assert!(ex.ownership.managed.is_empty());
    assert!(ex.ownership.vm_allocations.is_empty());
    assert!(ex.ownership.retiring_vms.is_empty());
    assert_eq!(
        ex.backend.nas.mutations(),
        ["create guard-lab-1", "delete uuid-1"]
    );
}

#[test]
fn failed_verified_delete_keeps_custody() {
    let mut ex = executor(FakeNas::standard(), config());
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));
    ex.backend.nas.with(|s| s.delete_fails = true);
    let r = send(&mut ex, "key-a", "lab-1", json!({"action":"vm.retire"}));
    assert_eq!(code(&r), Some(RefusalCode::BackendError));
    assert_eq!(
        ex.ownership
            .get(&vm_ref("lab-1"))
            .unwrap()
            .backend_id
            .as_deref(),
        Some("uuid-1")
    );
}

#[test]
fn retiring_vm_rejects_every_other_mutation_across_restart() {
    let mut ex = executor(FakeNas::standard(), config());
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));
    ex.backend.nas.with(|s| s.delete_fails = true);
    let failure = send(&mut ex, "key-a", "lab-1", json!({"action":"vm.retire"}));
    assert_eq!(code(&failure), Some(RefusalCode::BackendError));
    for _ in 0..2 {
        let calls = ex.backend.nas.with(|s| s.calls.len());
        for op in [
            json!({"action":"vm.start"}),
            json!({"action":"vm.stop","params":{}}),
            json!({"action":"vm.snapshot"}),
            json!({"action":"vm.revert","params":{"snapshot":"uuid-1_1"}}),
        ] {
            assert_eq!(
                code(&send(&mut ex, "key-a", "lab-1", op)),
                Some(RefusalCode::Conflict)
            );
        }
        assert_eq!(
            code(&send(
                &mut ex,
                "key-b",
                "lab-1",
                json!({"action":"vm.retire"})
            )),
            Some(RefusalCode::ForeignResource)
        );
        assert_eq!(ex.backend.nas.with(|s| s.calls.len()), calls);
        ex.ownership =
            serde_json::from_value(serde_json::to_value(&ex.ownership).unwrap()).unwrap();
    }
    assert_eq!(
        ex.backend.nas.mutations(),
        ["create guard-lab-1", "delete uuid-1"]
    );
    ex.backend.nas.with(|s| s.delete_fails = false);
    let _ = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action":"vm.retire"}),
    ));
    assert!(ex.ownership.retiring_vms.is_empty());
}

#[test]
fn retire_that_cannot_stop_keeps_the_record() {
    let nas = FakeNas::standard();
    nas.with(|s| s.stop_ignored = true);
    let mut ex = executor(nas, config());
    let _ = ok(&create(&mut ex, "key-a", "lab-1"));
    let _ = ok(&send(
        &mut ex,
        "key-a",
        "lab-1",
        json!({"action": "vm.start"}),
    ));
    let r = send(&mut ex, "key-a", "lab-1", json!({"action": "vm.retire"}));
    assert_eq!(code(&r), Some(RefusalCode::BackendError));
    assert!(ex.ownership.get(&vm_ref("lab-1")).is_some());
    assert!(
        !ex.backend
            .nas
            .mutations()
            .iter()
            .any(|c| c.starts_with("delete"))
    );
}

#[test]
fn disabled_refuses_everything() {
    let mut cfg = config();
    cfg.enabled = false;
    let mut ex = executor(FakeNas::standard(), cfg);
    assert!(code(&create(&mut ex, "key-a", "lab-1")).is_some());
    assert!(ex.backend.nas.with(|s| s.calls.is_empty()));
    assert!(
        code(&send(
            &mut ex,
            "key-a",
            "lab-1",
            json!({"action": "vm.start"})
        ))
        .is_some()
    );
}

#[test]
fn missing_network_or_image_refuses_create() {
    let nas = FakeNas::standard();
    nas.with(|s| s.networks.clear());
    let mut ex = executor(nas, config());
    assert_eq!(
        code(&create(&mut ex, "key-a", "lab-1")),
        Some(RefusalCode::Conflict)
    );

    let nas = FakeNas::standard();
    nas.with(|s| s.images[0].state = "uploading".into());
    let mut ex = executor(nas, config());
    assert_eq!(
        code(&create(&mut ex, "key-a", "lab-1")),
        Some(RefusalCode::Conflict)
    );
    assert!(ex.backend.nas.mutations().is_empty());
}

// ── Pure decisions ──────────────────────────────────────────────────

#[test]
fn spec_comes_only_from_the_template() {
    let cfg = config();
    let t = &cfg.templates[&id("lab-small")];
    let image: ImageInfo = FakeNas::standard().with(|s| s.images[0].clone());
    let s = spec::build(t, "guard-lab-1", &image).unwrap();
    spec::check_confined(&s).unwrap();
    assert_eq!(s.core.value, 2);
    assert_eq!(s.memory.value, 2048 * 1024);
    assert_eq!(s.dists.len(), 1);
    assert_eq!(s.dists[0].size, 20 * 1024 * 1024);
    assert!(s.dists[0].path.is_empty());
    assert_eq!(s.images[0].path, "/volume9/kvm/iso/lab-linux.iso");
    assert_eq!(s.networks[0].name, "vnet-lab");
    assert!(s.device.usb_devices.is_empty());
    assert!(s.other_config.share_directory.is_empty());
    assert!(!s.other_config.auto_matic_start_up);
    assert_eq!(s.other_config.keyboard_language, "en-us");
    assert_eq!(s.storage_name, "volume9");
}

#[test]
fn confinement_catches_a_widened_spec() {
    let cfg = config();
    let t = &cfg.templates[&id("lab-small")];
    let image: ImageInfo = FakeNas::standard().with(|s| s.images[0].clone());
    let base = spec::build(t, "guard-lab-1", &image).unwrap();
    let widen: [fn(&mut VmDetail); 5] = [
        |s| s.device.usb_devices.push(json!({"vendorID": "0x1"})),
        |s| s.other_config.share_directory.push(json!({"path": "/"})),
        |s| s.dists[0].path = "/volume1/other.qcow2".into(),
        |s| s.other_config.auto_matic_start_up = true,
        |s| s.networks.push(s.networks[0].clone()),
    ];
    for f in widen {
        let mut s = base.clone();
        f(&mut s);
        assert_eq!(
            spec::check_confined(&s).unwrap_err().code,
            RefusalCode::ForbiddenParameter
        );
    }
}

#[test]
fn template_config_rejects_passthrough_and_foreign_arch() {
    let base = json!({
        "source": {"image": "lab-linux"}, "arch": "x86_64", "system_type": "linux",
        "vcpus": 2, "memory_mib": 2048, "disk_gib": 20,
        "network": "vnet-lab", "storage": "volume9", "provenance": "synthetic"
    });
    for (k, v) in [
        ("usb_devices", json!([])),
        ("pci_passthrough", json!([])),
        ("cpu_mode", json!("host-passthrough")),
        ("share_directory", json!(["/"])),
        ("extra_disks", json!([])),
        ("autostart", json!(true)),
    ] {
        let mut t = base.clone();
        t[k] = v;
        let r: Result<super::VmTemplate, _> = serde_json::from_value(t);
        assert!(r.is_err(), "{k} should not parse");
    }
    let mut t = base;
    t["source"] = json!({"path": "/volume1/x.qcow2"});
    assert!(serde_json::from_value::<super::VmTemplate>(t).is_err());

    let mut cfg = config();
    let mut arm = cfg.templates[&id("lab-small")].clone();
    arm.arch = super::GuestArch::Aarch64;
    let _ = cfg.templates.insert(id("lab-arm"), arm);
    assert_eq!(cfg.validate().unwrap_err().code, RefusalCode::BackendError);

    let mut cfg = config();
    cfg.templates.get_mut(&id("lab-small")).unwrap().keyboard = "en".into();
    assert!(cfg.validate().is_err());
    let mut cfg = config();
    cfg.name_prefix = "a/b-".into();
    assert!(cfg.validate().is_err());
    config().validate().unwrap();
}

#[test]
fn quota_math_counts_only_vms_and_refuses_unknown_templates() {
    let cfg = config();
    let t = &cfg.templates[&id("lab-small")];
    let mut own = Ownership::default();
    let entry = |kind, name: &str, owner: &str, tpl: Option<&str>| Managed {
        resource: ResourceRef::new(kind, id(name)),
        owner: id(owner),
        backend_id: Some(format!("nas-{name}")),
        template: tpl.map(id),
        created_at: 0,
        created_by_request: id("r"),
    };
    own.insert(entry(ResourceKind::Vm, "a1", "worker-a", Some("lab-small")))
        .unwrap();
    own.insert(entry(
        ResourceKind::ComposeProject,
        "p1",
        "worker-a",
        Some("web"),
    ))
    .unwrap();
    own.insert(entry(ResourceKind::Vm, "b1", "worker-b", Some("lab-small")))
        .unwrap();
    assert!(quota::check(&cfg, &own, &id("worker-a"), t).is_err());
    let _ = own.vm_allocations.insert(
        id("a1"),
        crate::ownership::VmAllocation {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
    );
    let u = quota::check(&cfg, &own, &id("worker-a"), t).unwrap();
    assert_eq!((u.vms, u.vcpus, u.memory_mib, u.disk_gib), (2, 4, 4096, 40));
    assert_eq!(
        quota::check(&cfg, &own, &id("nobody"), t).unwrap_err().code,
        RefusalCode::QuotaExceeded
    );
    own.insert(entry(
        ResourceKind::Vm,
        "a2",
        "worker-a",
        Some("retired-tpl"),
    ))
    .unwrap();
    assert_eq!(
        quota::usage(&cfg, &own, &id("worker-a")).unwrap_err().code,
        RefusalCode::QuotaExceeded
    );
}

#[test]
fn identity_needs_internal_name_and_display_name() {
    let cfg = config();
    let m = Managed {
        resource: vm_ref("lab-1"),
        owner: id("worker-a"),
        backend_id: Some("uuid-1".into()),
        template: Some(id("lab-small")),
        created_at: 0,
        created_by_request: id("r"),
    };
    let good = [summary("uuid-1", "guard-lab-1", "shutoff")];
    assert_eq!(
        identity::verify(&cfg, &good, &m).unwrap().vir_name,
        "uuid-1"
    );
    let dup = [
        summary("uuid-1", "guard-lab-1", "shutoff"),
        summary("uuid-1", "guard-lab-1", "shutoff"),
    ];
    assert!(identity::verify(&cfg, &dup, &m).is_err());
    let mut none = m;
    none.backend_id = None;
    assert!(identity::verify(&cfg, &good, &none).is_err());

    assert!(identity::present(&cfg, &good, &id("lab-1")));
    assert!(identity::present(&cfg, &good, &id("uuid-1")));
    assert!(!identity::present(&cfg, &good, &id("lab-2")));
    let upper = [summary("uuid-7", "GUARD-LAB-2", "shutoff")];
    assert!(identity::present(&cfg, &upper, &id("lab-2")));
}

#[test]
fn run_refuses_a_non_vm_action() {
    let nas = FakeNas::standard();
    let cfg = config();
    let principal = Principal {
        id: id("worker-a"),
        roles: std::iter::once(Role::ResourceManager).collect(),
    };
    let request = crate::Request::from_json(
        &json!({"schema":1,"request_id":"r1","resource":{"kind":"host","id":"nas"},
                "op":{"action":"diagnostics.run"}})
        .to_string(),
    )
    .unwrap();
    let own = Ownership::default();
    let r = block(run(
        &nas,
        &cfg,
        Context {
            principal: &principal,
            request: &request,
            managed: None,
            ownership: &own,
            headroom: None,
        },
    ));
    assert!(r.is_err());
}
