//! The capacity snapshot over recorded answers. All values are made up.
#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};

use super::{Reading, Readings, build, to_json};
use crate::error::UgosError;
use crate::types::telemetry::{
    Availability, CapacitySnapshot, CpuBasis, Measurement, MeasurementKind, Provider, RunState,
};

const NOW: i64 = 1_800_000_000;
const STALE: u64 = 120;
const GIB: i64 = 1 << 30;
const KIB_PER_GIB: i64 = 1 << 20;

const RUNNING_VM: &str = "00000000-0000-4000-8000-000000000001";
const STOPPED_VM: &str = "00000000-0000-4000-8000-000000000002";

fn ok(value: Value) -> Reading {
    Reading {
        observed_at: NOW,
        answer: Ok(value),
    }
}

fn err(error: UgosError) -> Reading {
    Reading {
        observed_at: NOW,
        answer: Err(error),
    }
}

fn denied() -> UgosError {
    UgosError::Api {
        code: 1008,
        msg: "Standard users do not have permission to access this interface".into(),
    }
}

fn task_manager(time: i64) -> Value {
    json!({
        "cpu": [{"used_percent": 12.5, "temp": 50.0, "time": time}],
        "mem": [{"used_percent": 40.0, "time": time}],
        "disk": [], "volume": [], "net": [], "cpu_fan": [], "device_fan": [], "gpu": []
    })
}

fn kvm_vm(id: &str, name: &str, status: &str, guest_used_kib: i64) -> Value {
    json!({
        "virName": id,
        "virDisplayName": name,
        "storageName": "volume1",
        "status": status,
        "guestCpuPercent": 3,
        "guestTotalMemory": 4 * KIB_PER_GIB,
        "guestUsedMemory": guest_used_kib,
        "hostCpuPercent": 2,
        "hostUsedMemory": 3 * KIB_PER_GIB,
        "hostTotalMemory": 32 * KIB_PER_GIB,
    })
}

fn kvm(vms: &[Value]) -> Value {
    json!({
        "hostStats": {
            "cpuUtil": 9.0,
            "hostTotalMem": 32 * GIB,
            "totalUsedMem": 20 * GIB,
            "vmUsedMem": 4 * GIB,
            "otherUsedMem": 16 * GIB,
        },
        "vmList": vms,
    })
}

fn pools() -> Value {
    json!({"result": [
        {"name": "pool1", "label": "Storage Pool 1", "status": 0,
         "total": 1000 * GIB, "used": 900 * GIB, "free": 100 * GIB,
         "disks": [{"dev_name": "/dev/nvme0n1", "slot": "1"}]},
    ]})
}

fn volumes() -> Value {
    json!({"result": [
        {"name": "volume1", "poolname": "pool1", "device": "/dev/mapper/vg1-volume_1",
         "mntpath": "/volume1", "mntpaths": ["/volume1"],
         "total": 1000 * GIB, "used": 950 * GIB, "available": 50 * GIB,
         "space_alert_percent": 10},
    ]})
}

fn containers() -> Value {
    json!({"total": 3, "result": [
        {"containerId": "c0ffee01", "name": "web", "status": "running"},
        {"containerId": "c0ffee02", "name": "batch", "status": "exited"},
        {"containerId": "c0ffee03", "name": "new", "status": "running"},
    ]})
}

fn container_stats() -> Value {
    json!({"result": [
        {"containerId": "c0ffee01", "cpuUsage": 1.5, "memUsage": 104_857_600,
         "totalMemory": 32 * GIB, "status": "running",
         "nasIPs": ["192.0.2.10"], "portMapping": []},
        {"containerId": "c0ffee02", "cpuUsage": 0, "memUsage": 0, "status": "exited"},
    ]})
}

fn healthy() -> Readings {
    Readings {
        task_manager: ok(task_manager(NOW - 2)),
        kvm: ok(kvm(&[
            kvm_vm(RUNNING_VM, "builder", "running", 3 * KIB_PER_GIB),
            kvm_vm(STOPPED_VM, "spare", "shutoff", 0),
        ])),
        pools: ok(pools()),
        volumes: ok(volumes()),
        containers: ok(containers()),
        container_stats: ok(container_stats()),
    }
}

fn snap(readings: &Readings) -> CapacitySnapshot {
    build(readings, STALE)
}

fn int(m: &Measurement) -> i64 {
    m.value
        .as_ref()
        .and_then(serde_json::Number::as_i64)
        .unwrap()
}

fn float(m: &Measurement) -> f64 {
    m.value
        .as_ref()
        .and_then(serde_json::Number::as_f64)
        .unwrap()
}

fn provider(s: &CapacitySnapshot, p: Provider) -> &crate::types::telemetry::ProviderHealth {
    s.providers.iter().find(|h| h.provider == p).unwrap()
}

fn vm<'a>(s: &'a CapacitySnapshot, id: &str) -> &'a crate::types::telemetry::VmTelemetry {
    s.vms.iter().find(|v| v.id == id).unwrap()
}

#[test]
fn a_healthy_nas_gives_current_figures_with_their_source() {
    let s = snap(&healthy());
    assert_eq!(s.schema_version, 1);
    assert_eq!(s.collected_at, NOW);

    let cpu = &s.host.cpu_used;
    assert_eq!(cpu.availability, Availability::Ok);
    assert!((float(cpu) - 12.5).abs() < f64::EPSILON);
    assert_eq!(cpu.cpu_basis, Some(CpuBasis::WholeHost));
    assert_eq!(cpu.provider, Provider::TaskManager);
    assert_eq!(cpu.sampled_at, Some(NOW - 2));
    assert_eq!(cpu.age_seconds, Some(2));

    assert_eq!(int(&s.host.memory_total), 32 * GIB);
    assert_eq!(int(&s.host.memory_used), 20 * GIB);
    let available = &s.host.memory_available;
    assert_eq!(available.kind, MeasurementKind::Derived);
    assert_eq!(available.availability, Availability::Ok);
    assert_eq!(int(available), 12 * GIB);

    // KiB from the KVM app arrive as bytes.
    let running = vm(&s, RUNNING_VM);
    assert_eq!(running.state, RunState::Running);
    assert_eq!(int(&running.guest_memory_used), 3 * GIB);
    assert_eq!(running.guest_memory_used.kind, MeasurementKind::Actual);
    assert_eq!(int(&running.guest_memory_assigned), 4 * GIB);
    assert_eq!(
        running.guest_memory_assigned.kind,
        MeasurementKind::Assigned
    );
    assert_eq!(running.guest_cpu.cpu_basis, Some(CpuBasis::Unverified));

    assert!(
        s.providers
            .iter()
            .all(|p| p.availability == Availability::Ok)
    );
    assert_eq!(s.providers.len(), Provider::ALL.len());
}

#[test]
fn storage_pressure_is_derived_per_pool_and_volume() {
    let s = snap(&healthy());
    let pool = &s.pools[0];
    assert_eq!(pool.id, "pool1");
    assert_eq!(pool.status_code, Some(0));
    assert!((float(&pool.used_percent) - 90.0).abs() < f64::EPSILON);
    assert_eq!(pool.used_percent.kind, MeasurementKind::Derived);

    let volume = &s.volumes[0];
    assert_eq!(volume.pool.as_deref(), Some("pool1"));
    assert!((float(&volume.free_percent) - 5.0).abs() < f64::EPSILON);
    assert_eq!(volume.alert_percent.kind, MeasurementKind::Configured);
    assert_eq!(volume.low_space, Some(true));
}

#[test]
fn a_pool_without_capacity_is_not_reported_as_empty() {
    let mut r = healthy();
    r.pools = ok(json!({"result": [{"name": "pool2", "total": 0, "used": 0, "free": 0}]}));
    let s = snap(&r);
    let pool = &s.pools[0];
    assert_eq!(pool.total.availability, Availability::Unavailable);
    assert_eq!(pool.total.value, None);
    assert_eq!(pool.used_percent.value, None);
}

#[test]
fn a_stopped_guest_is_not_a_failed_reading() {
    let s = snap(&healthy());
    let stopped = vm(&s, STOPPED_VM);
    assert_eq!(stopped.state, RunState::Stopped);
    for m in [
        &stopped.guest_cpu,
        &stopped.host_cpu,
        &stopped.guest_memory_used,
        &stopped.host_memory_used,
    ] {
        assert_eq!(m.availability, Availability::Unavailable);
        assert_eq!(m.value, None, "a stopped guest's use is unknown, not 0");
        assert!(m.note.as_deref().unwrap().contains("stopped"));
    }
    // What it was given is still known.
    assert_eq!(stopped.guest_memory_assigned.availability, Availability::Ok);
    // And the provider itself is fine.
    assert_eq!(
        provider(&s, Provider::KvmOverview).availability,
        Availability::Ok
    );
}

#[test]
fn memory_equal_to_the_assignment_is_labelled_as_the_assignment() {
    let mut r = healthy();
    r.kvm = ok(kvm(&[kvm_vm(
        RUNNING_VM,
        "builder",
        "running",
        4 * KIB_PER_GIB,
    )]));
    let s = snap(&r);
    let used = &vm(&s, RUNNING_VM).guest_memory_used;
    assert_eq!(used.kind, MeasurementKind::Assigned);
    assert!(used.note.as_deref().unwrap().contains("assign"));
}

#[test]
fn a_running_guest_reporting_no_memory_is_not_measured() {
    let mut r = healthy();
    r.kvm = ok(kvm(&[kvm_vm(RUNNING_VM, "builder", "running", 0)]));
    let s = snap(&r);
    let used = &vm(&s, RUNNING_VM).guest_memory_used;
    assert_eq!(used.availability, Availability::Unavailable);
    assert_eq!(used.value, None);
}

#[test]
fn an_old_sample_is_stale_and_not_current() {
    let mut r = healthy();
    r.task_manager = ok(task_manager(NOW - 600));
    let s = snap(&r);
    let cpu = &s.host.cpu_used;
    assert_eq!(cpu.availability, Availability::Stale);
    assert_eq!(cpu.age_seconds, Some(600));
    // The value is kept for the reader, but is not current.
    assert!(cpu.value.is_some());
    assert!(cpu.current().is_none());
    assert_eq!(
        provider(&s, Provider::TaskManager).availability,
        Availability::Stale
    );
}

#[test]
fn the_stale_threshold_is_inclusive_and_counts_clock_skew() {
    let age = |time: i64| {
        let mut r = healthy();
        r.task_manager = ok(task_manager(time));
        snap(&r).host.cpu_used.availability
    };
    let limit = i64::try_from(STALE).unwrap();
    assert_eq!(age(NOW - limit), Availability::Ok);
    assert_eq!(age(NOW - limit - 1), Availability::Stale);
    // A sample from the future means the clocks disagree.
    assert_eq!(age(NOW + limit + 1), Availability::Stale);
}

#[test]
fn an_absent_sample_is_unavailable_not_zero() {
    let mut r = healthy();
    r.task_manager = ok(json!({"cpu": [], "mem": [{"used_percent": 40.0}]}));
    let s = snap(&r);
    assert_eq!(s.host.cpu_used.availability, Availability::Unavailable);
    assert_eq!(s.host.cpu_used.value, None);
    // Present, but without a time: kept, and said so.
    let mem = &s.host.memory_used_percent;
    assert_eq!(mem.availability, Availability::Ok);
    assert_eq!(mem.sampled_at, None);
    assert!(mem.note.as_deref().unwrap().contains("no sample time"));

    let json: Value = serde_json::from_str(&to_json(&s)).unwrap();
    assert_eq!(json["host"]["cpu_used"]["value"], Value::Null);
}

#[test]
fn a_denied_provider_says_so_and_leaves_the_others_alone() {
    let mut r = healthy();
    r.task_manager = err(denied());
    r.kvm = err(denied());
    let s = snap(&r);
    assert_eq!(s.host.cpu_used.availability, Availability::Denied);
    assert_eq!(s.host.memory_total.availability, Availability::Denied);
    assert_eq!(s.host.memory_available.availability, Availability::Denied);
    assert_eq!(s.host.memory_available.value, None);
    assert_eq!(s.vms.len(), 0);
    let health = provider(&s, Provider::KvmOverview);
    assert_eq!(health.availability, Availability::Denied);
    assert!(health.note.as_deref().unwrap().contains("1008"));
    // Storage was still read.
    assert_eq!(s.pools.len(), 1);
}

#[test]
fn an_app_that_is_not_installed_is_unsupported() {
    let mut r = healthy();
    r.kvm = err(UgosError::AppNotFound("com.ugreen.kvm".into()));
    r.containers = err(UgosError::AppNotFound("com.ugreen.docker".into()));
    r.container_stats = err(UgosError::AppNotFound("com.ugreen.docker".into()));
    let s = snap(&r);
    assert_eq!(s.host.memory_total.availability, Availability::Unsupported);
    assert!(s.vms.is_empty() && s.containers.is_empty());
    for p in [
        Provider::KvmOverview,
        Provider::DockerContainers,
        Provider::DockerContainerStats,
    ] {
        assert_eq!(provider(&s, p).availability, Availability::Unsupported);
    }
}

#[test]
fn a_field_the_firmware_does_not_send_is_unsupported() {
    let mut r = healthy();
    r.kvm = ok(json!({"vmList": [{"virName": RUNNING_VM, "status": "running"}]}));
    let s = snap(&r);
    assert_eq!(s.host.memory_total.availability, Availability::Unsupported);
    let running = vm(&s, RUNNING_VM);
    assert_eq!(running.guest_cpu.availability, Availability::Unsupported);
    assert_eq!(running.guest_cpu.value, None);
}

#[test]
fn malformed_answers_are_errors_not_zeros() {
    let mut r = healthy();
    r.task_manager = ok(json!("nope"));
    r.kvm = ok(json!({"hostStats": {}, "vmList": "nope"}));
    r.pools = ok(json!({"result": {"name": "pool1"}}));
    r.volumes = err(UgosError::Json(
        serde_json::from_str::<Value>("{").unwrap_err(),
    ));
    let s = snap(&r);
    assert_eq!(s.host.cpu_used.availability, Availability::Error);
    assert_eq!(s.host.memory_total.availability, Availability::Error);
    for p in [
        Provider::TaskManager,
        Provider::KvmOverview,
        Provider::StoragePools,
        Provider::StorageVolumes,
    ] {
        let health = provider(&s, p);
        assert_eq!(health.availability, Availability::Error, "{p:?}");
        assert!(health.note.as_deref().unwrap().contains("malformed"));
    }

    // One bad field spoils that figure only.
    let mut r = healthy();
    let mut bad = kvm_vm(RUNNING_VM, "builder", "running", 3 * KIB_PER_GIB);
    bad["guestUsedMemory"] = json!("lots");
    r.kvm = ok(kvm(&[bad]));
    let s = snap(&r);
    let running = vm(&s, RUNNING_VM);
    assert_eq!(running.guest_memory_used.availability, Availability::Error);
    assert_eq!(running.guest_memory_assigned.availability, Availability::Ok);
}

#[test]
fn a_transport_error_does_not_leak_the_address() {
    let mut r = healthy();
    r.pools = err(UgosError::Refused(
        "https://nas.example:9443/?token=SECRET".into(),
    ));
    let s = snap(&r);
    let json = to_json(&s);
    assert!(!json.contains("SECRET"));
    assert!(!json.contains("nas.example"));
}

#[test]
fn containers_tell_stopped_from_unmeasured_from_failed() {
    let s = snap(&healthy());
    let by_id = |id: &str| s.containers.iter().find(|c| c.id == id).unwrap();

    let web = by_id("c0ffee01");
    assert_eq!(web.memory_used.availability, Availability::Ok);
    assert_eq!(int(&web.memory_used), 104_857_600);
    assert_eq!(web.cpu.cpu_basis, Some(CpuBasis::Unverified));

    let batch = by_id("c0ffee02");
    assert_eq!(batch.state, RunState::Stopped);
    assert_eq!(batch.cpu.availability, Availability::Unavailable);
    assert_eq!(
        batch.cpu.value, None,
        "UGOS sends 0 for a stopped container"
    );

    let new = by_id("c0ffee03");
    assert_eq!(new.memory_used.availability, Availability::Unavailable);
    assert!(
        new.memory_used
            .note
            .as_deref()
            .unwrap()
            .contains("no figures")
    );

    let mut r = healthy();
    r.container_stats = err(denied());
    let s = snap(&r);
    let web = s.containers.iter().find(|c| c.id == "c0ffee01").unwrap();
    assert_eq!(web.cpu.availability, Availability::Denied);
    assert_eq!(
        provider(&s, Provider::DockerContainers).availability,
        Availability::Ok
    );
}

#[test]
fn a_short_container_page_is_flagged() {
    let mut r = healthy();
    r.containers = ok(json!({"total": 5000, "result": [
        {"containerId": "c0ffee01", "name": "web", "status": "running"}
    ]}));
    let s = snap(&r);
    let note = provider(&s, Provider::DockerContainers)
        .note
        .clone()
        .unwrap();
    assert!(note.contains("5000"));
}

#[test]
fn entries_without_an_id_are_left_out_not_keyed_by_name() {
    let mut r = healthy();
    r.kvm = ok(kvm(&[kvm_vm("", "nameless", "running", KIB_PER_GIB)]));
    let s = snap(&r);
    assert_eq!(s.vms.len(), 0);
    assert!(
        provider(&s, Provider::KvmOverview)
            .note
            .as_deref()
            .unwrap()
            .contains("without an id")
    );
}

#[test]
fn the_schema_carries_no_paths_addresses_or_serials() {
    let mut r = healthy();
    r.task_manager = ok(json!({
        "cpu": [{"used_percent": 1.0, "time": NOW}],
        "mem": [{"used_percent": 1.0, "time": NOW}],
    }));
    let json = to_json(&snap(&r));
    for needle in [
        "/dev/",
        "/volume1",
        "192.0.2.10",
        "mntpath",
        "serial",
        "cmdline",
        "password",
        "token",
    ] {
        assert!(!json.contains(needle), "{needle} leaked into {json}");
    }
}

#[test]
fn every_unknown_value_serialises_as_null() {
    let r = Readings {
        task_manager: err(denied()),
        kvm: err(UgosError::AppNotFound(String::new())),
        pools: err(UgosError::AppServiceError(String::new())),
        volumes: err(UgosError::LoginExpired),
        containers: err(UgosError::Refused(String::new())),
        container_stats: err(UgosError::Refused(String::new())),
    };
    let json: Value = serde_json::from_str(&to_json(&snap(&r))).unwrap();
    for (name, m) in json["host"].as_object().unwrap() {
        assert_eq!(m["value"], Value::Null, "{name}");
        assert_ne!(m["availability"], "ok", "{name}");
    }
}

#[test]
fn invalid_numbers_and_times_cannot_signal_available_capacity() {
    let mut r = healthy();
    r.task_manager = ok(
        json!({"cpu":[{"used_percent":0,"time":"yesterday"}],"mem":[{"used_percent":101,"time":NOW}]}),
    );
    r.volumes =
        ok(json!({"result":[{"name":"v","total":100,"available":101,"space_alert_percent":10}]}));
    r.pools = ok(json!({"result":[{"name":"p","total":100,"used":-1,"free":0.5}]}));
    let s = snap(&r);
    for m in [
        &s.host.cpu_used,
        &s.host.memory_used_percent,
        &s.volumes[0].available,
        &s.pools[0].used,
        &s.pools[0].free,
    ] {
        assert_eq!(m.availability, Availability::Error);
        assert_eq!(m.value, None);
    }
    assert_eq!(s.volumes[0].low_space, None);
    assert_eq!(
        provider(&s, Provider::TaskManager).availability,
        Availability::Error
    );
}

#[test]
fn storage_alert_uses_unrounded_fraction() {
    let mut r = healthy();
    r.volumes =
        ok(json!({"result":[{"name":"v","total":10000,"available":999,"space_alert_percent":10}]}));
    let s = snap(&r);
    assert_eq!(s.volumes[0].low_space, Some(true));
}

#[test]
fn malformed_vm_list_preserves_valid_host_memory() {
    let mut r = healthy();
    let mut answer = kvm(&[]);
    answer["vmList"] = json!(true);
    r.kvm = ok(answer);
    let s = snap(&r);
    assert_eq!(int(&s.host.memory_available), 12 * GIB);
    assert_eq!(
        provider(&s, Provider::KvmOverview).availability,
        Availability::Error
    );
}

#[test]
fn duplicate_stats_or_state_changes_cannot_report_healthy_idle_containers() {
    let mut r = healthy();
    r.container_stats =
        ok(json!({"result":[{"containerId":"c0ffee01","status":"exited","cpuUsage":0}]}));
    assert_eq!(
        snap(&r).containers[0].cpu.availability,
        Availability::Unavailable
    );
    r.container_stats = ok(
        json!({"result":[{"containerId":"c0ffee01","cpuUsage":90},{"containerId":"c0ffee01","cpuUsage":0}]}),
    );
    let s = snap(&r);
    assert_eq!(s.containers[0].cpu.availability, Availability::Error);
    assert_eq!(
        provider(&s, Provider::DockerContainerStats).availability,
        Availability::Error
    );
}

#[test]
fn missing_or_duplicate_identities_mark_incomplete_providers() {
    let mut r = healthy();
    r.pools = ok(json!({"result":[{"total":100}]}));
    r.volumes = ok(json!({"result":[{"name":"v"},{"name":"v"}]}));
    r.containers = ok(json!({"result":[{"containerId":""}]}));
    r.kvm = ok(kvm(&[
        kvm_vm("duplicate", "one", "running", 1),
        kvm_vm("duplicate", "two", "running", 1),
    ]));
    let s = snap(&r);
    assert!(
        s.pools.is_empty() && s.volumes.is_empty() && s.containers.is_empty() && s.vms.is_empty()
    );
    for source in [
        Provider::StoragePools,
        Provider::StorageVolumes,
        Provider::DockerContainers,
        Provider::KvmOverview,
    ] {
        let p = provider(&s, source);
        assert_eq!(p.availability, Availability::Error);
        assert_eq!(p.records, Some(0));
    }
}
