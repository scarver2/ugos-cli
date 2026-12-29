#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unused_async_trait_impl
)]

use std::future::Future;
use std::sync::Mutex;

use serde_json::{Value, json};
use ugos_client::ops::telemetry::{Reading, Readings, build};

use super::*;
use crate::audit::{AuditLog, Phase};
use crate::backend::{Backend, Context, Done};
use crate::executor::NoGrants;
use crate::id::ResourceRef;
use crate::policy::Policy;
use crate::principal::{IdentityMap, Principal, Role, TransportIdentity};
use crate::{Executor, Outcome};

const NOW: u64 = 1_700_000_000;
const GIB: u64 = 1024 * MIB;
const IMAGE: &str = "docker.io/library/app:1@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn id(s: &str) -> CanonicalId {
    CanonicalId::parse(s).unwrap()
}

fn limits() -> Value {
    json!({
        "max_memory_mib": 16_384, "max_cpu_millis": 8000,
        "memory_reserve_mib": 8192, "free_percent": 20,
        "compose_volume": "volume1",
        "volumes": {"volume1": 100_000, "volume9": 100_000}
    })
}

/// `web` takes 1 GiB, 1 core and 1000 MiB of storage, `big` twice that.
fn compose() -> ComposeConfig {
    let template = |n: u64| {
        json!({
            "volumes": {"data": {"size_mib": 1000 * n}},
            "services": {"app": {
                "image": IMAGE, "cpu_millis": 1000 * n, "memory_mib": 1024 * n,
                "mounts": [{"volume": "data", "target": "/data"}]
            }}
        })
    };
    serde_json::from_value(json!({
        "enabled": true, "images": [IMAGE],
        "templates": {"web": template(1), "big": template(2)}
    }))
    .unwrap()
}

/// `lab` takes 2 GiB, 2 cores and a 10 GiB disk on `volume9`.
fn vm() -> VmConfig {
    serde_json::from_value(json!({
        "enabled": true, "max_snapshots_per_vm": 1,
        "templates": {"lab": {
            "source": {"image": "lab-linux"}, "arch": "x86_64", "system_type": "linux",
            "vcpus": 2, "memory_mib": 2048, "disk_gib": 10,
            "network": "vnet-lab", "storage": "volume9", "provenance": "test"
        }}
    }))
    .unwrap()
}

/// What the NAS reports: 32 GiB of memory with `free` available, and two
/// volumes of 1000 GiB with 500 free.
fn answers(free: u64) -> Value {
    let total = 32 * GIB;
    json!({
        "taskmgr": {
            "cpu": [{"used_percent": 1, "time": NOW}],
            "mem": [{"used_percent": 0, "time": NOW}]
        },
        "kvm": {
            "hostStats": {"hostTotalMem": total, "totalUsedMem": total - free, "vmUsedMem": 0},
            "vmList": []
        },
        "volumes": {"result": [
            {"name": "volume1", "total": 1000 * GIB, "available": 500 * GIB},
            {"name": "volume9", "total": 1000 * GIB, "available": 500 * GIB}
        ]}
    })
}

/// A NAS that answers with `answers` and does as it is told.
struct Nas {
    limits: Option<CapacityConfig>,
    vm: VmConfig,
    compose: ComposeConfig,
    answers: Mutex<Value>,
    /// Seconds ago the answers arrived.
    age: u64,
    /// What the next action ends in.
    next: Mutex<Option<Refusal>>,
    sent: Mutex<Vec<&'static str>>,
}

impl Nas {
    fn snapshot(&self) -> CapacitySnapshot {
        let answers = self.answers.lock().unwrap().clone();
        let read = |key: &str| Reading {
            observed_at: i64::try_from(NOW - self.age).unwrap(),
            answer: answers
                .get(key)
                .cloned()
                .ok_or_else(|| ugos_client::error::UgosError::Refused("no answer".into())),
        };
        let readings = Readings {
            task_manager: read("taskmgr"),
            kvm: read("kvm"),
            pools: read("pools"),
            volumes: read("volumes"),
            containers: read("containers"),
            container_stats: read("stats"),
        };
        build(&readings, 120)
    }
}

impl Backend for Nas {
    async fn exists(&self, _: &ResourceRef) -> Result<bool, Refusal> {
        Ok(false)
    }
    async fn reserve(
        &self,
        request: &Request,
        ownership: &Ownership,
    ) -> Result<Option<Reservation>, Refusal> {
        let limits = self.limits.as_ref();
        let Some(plan) = plan(limits, &self.vm, &self.compose, request, ownership)? else {
            return Ok(None);
        };
        plan.headroom(&self.snapshot(), NOW)?;
        Ok(plan.reservation)
    }
    async fn execute(&self, ctx: Context<'_>) -> Result<Done, Refusal> {
        self.sent.lock().unwrap().push(ctx.request.op.name());
        let next = self.next.lock().unwrap().take();
        if let Some(refusal) = next {
            return Err(refusal);
        }
        Ok(Done {
            result: json!({"vcpus": 2, "memory_mib": 2048, "disk_gib": 10}),
            backend_id: Some(format!("nas-{}", ctx.request.resource.id)),
        })
    }
}

fn guard(limits: &Value, free: u64) -> Executor<Nas> {
    let mut identities = IdentityMap::default();
    for (key, name) in [("key-a", "worker-a"), ("key-b", "worker-b")] {
        let p = Principal {
            id: id(name),
            roles: [Role::DevOperator, Role::ResourceManager].into(),
        };
        let _ = identities.principals.insert(key.into(), p);
    }
    Executor {
        identities,
        policy: Policy::default(),
        ownership: Ownership::default(),
        ownership_file: None,
        audit: AuditLog::in_memory(),
        backend: Nas {
            limits: serde_json::from_value(limits.clone()).unwrap(),
            vm: vm(),
            compose: compose(),
            answers: Mutex::new(answers(free)),
            age: 0,
            next: Mutex::new(None),
            sent: Mutex::new(Vec::new()),
        },
        grants: NoGrants,
        now: || NOW,
    }
}

fn block<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// Ask for `action` on `name` with `key`; a VM action names a VM.
fn ask(ex: &mut Executor<Nas>, key: &str, action: &str, name: &str, params: &Value) -> Outcome {
    let kind = if action.starts_with("vm.") {
        "vm"
    } else {
        "compose_project"
    };
    let mut op = json!({"action": action});
    if !params.is_null() {
        op["params"] = params.clone();
    }
    let request = json!({
        "schema": 1, "request_id": format!("r{}", ex.audit.receipts().len()),
        "resource": {"kind": kind, "id": name}, "op": op
    });
    let identity = TransportIdentity(key.into());
    block(ex.handle(&identity, &request.to_string())).outcome
}

fn create(ex: &mut Executor<Nas>, key: &str, name: &str, template: &str) -> Outcome {
    let action = if template == "lab" {
        "vm.create"
    } else {
        "compose.create"
    };
    ask(ex, key, action, name, &json!({"template": template}))
}

#[track_caller]
fn done(out: &Outcome) {
    assert!(matches!(out, Outcome::Ok { .. }), "{out:?}");
}

/// `out` was refused with `code` before anything was sent or recorded.
#[track_caller]
fn refused(out: &Outcome, code: RefusalCode, says: &str) {
    let Outcome::Refused { refusal } = out else {
        panic!("expected a refusal, got {out:?}");
    };
    assert_eq!(refusal.code, code, "{refusal}");
    assert!(refusal.message.contains(says), "{refusal}");
}

fn with(mut value: Value, pointer: &str, new: Value) -> Value {
    *value.pointer_mut(pointer).unwrap() = new;
    value
}

#[test]
fn every_limit_holds_for_all_principals_together() {
    // Worker A holds one `web`; then worker B asks for another.
    for (field, exact) in [
        ("/max_memory_mib", 2048),
        ("/max_cpu_millis", 2000),
        ("/volumes/volume1", 2000),
    ] {
        for (limit, fits) in [(exact, true), (exact - 1, false)] {
            let mut ex = guard(&with(limits(), field, json!(limit)), 31 * GIB);
            done(&create(&mut ex, "key-a", "one", "web"));
            let (before, receipts) = (ex.ownership.clone(), ex.audit.receipts().len());
            let out = create(&mut ex, "key-b", "two", "web");
            if fits {
                done(&out);
                continue;
            }
            refused(&out, RefusalCode::QuotaExceeded, "for all principals");
            assert_eq!(ex.ownership, before, "{field}");
            assert_eq!(*ex.backend.sent.lock().unwrap(), ["compose.create"]);
            // One receipt, and no intent that would need reconciling.
            let new = &ex.audit.receipts()[receipts..];
            assert_eq!(new.len(), 1);
            assert_eq!(new[0].entry.phase, Phase::Refused);
            // Removing the first makes room, whoever owned it.
            let _ = ex
                .ownership
                .remove(&ResourceRef::new(ResourceKind::ComposeProject, id("one")));
            done(&create(&mut ex, "key-b", "two", "web"));
        }
    }
}

#[test]
fn vms_and_projects_share_one_budget_and_snapshots_are_counted() {
    let mut ex = guard(&with(limits(), "/max_memory_mib", json!(3072)), 31 * GIB);
    done(&create(&mut ex, "key-a", "guest", "lab"));
    let given = &ex.ownership.reservations["vm:guest"];
    // The disk, and one snapshot as large.
    assert_eq!(given.storage_mib, 20 * 1024);
    assert_eq!((given.cpu_millis, given.volume.as_str()), (2000, "volume9"));
    let out = create(&mut ex, "key-b", "two", "big");
    refused(&out, RefusalCode::QuotaExceeded, "memory limit");
    done(&create(&mut ex, "key-b", "one", "web"));

    for (limit, fits) in [(20 * 1024, true), (20 * 1024 - 1, false)] {
        let mut ex = guard(&with(limits(), "/volumes/volume9", json!(limit)), 31 * GIB);
        let out = create(&mut ex, "key-a", "guest", "lab");
        assert_eq!(matches!(out, Outcome::Ok { .. }), fits, "{out:?}");
    }
    // A volume without a limit takes nothing.
    let mut none = limits();
    let _ = none["volumes"].as_object_mut().unwrap().remove("volume9");
    let out = create(&mut guard(&none, 31 * GIB), "key-a", "guest", "lab");
    refused(&out, RefusalCode::QuotaExceeded, "storage limit");
}

#[test]
fn memory_and_storage_reserves_stay_free_even_if_everything_grows() {
    // `web` may grow to 1 GiB, and 8 GiB must stay.
    for (free, fits) in [(9 * GIB, true), (9 * GIB - 1, false)] {
        let mut ex = guard(&limits(), free);
        let out = create(&mut ex, "key-a", "one", "web");
        if fits {
            done(&out);
            // The first is still expected to grow, so a second needs more.
            let out = create(&mut ex, "key-b", "two", "web");
            refused(&out, RefusalCode::QuotaExceeded, "memory left");
        } else {
            refused(&out, RefusalCode::QuotaExceeded, "memory left");
        }
    }
    // 20 percent of 1000 GiB must stay, beside the 1000 MiB of `web`.
    let edge = 200 * GIB + 1000 * MIB;
    for (free, fits) in [(edge, true), (edge - 1, false), (0, false)] {
        let mut ex = guard(&limits(), 31 * GIB);
        let low = with(
            answers(31 * GIB),
            "/volumes/result/0/available",
            json!(free),
        );
        *ex.backend.answers.lock().unwrap() = low;
        let out = create(&mut ex, "key-a", "one", "web");
        if fits {
            done(&out);
        } else {
            refused(&out, RefusalCode::QuotaExceeded, "storage left");
            // The other volume is not short, so a VM there still fits.
            done(&create(&mut ex, "key-a", "guest", "lab"));
        }
    }
}

#[test]
fn the_lower_of_the_two_memory_sources_counts() {
    let mut ex = guard(&limits(), 31 * GIB);
    // 75 percent of 32 GiB in use leaves 8, while the KVM app says 31.
    *ex.backend.answers.lock().unwrap() =
        with(answers(31 * GIB), "/taskmgr/mem/0/used_percent", json!(75));
    let out = create(&mut ex, "key-a", "one", "web");
    refused(&out, RefusalCode::QuotaExceeded, "memory left");
}

#[test]
fn a_missing_wrong_or_old_reading_refuses_growth() {
    let good = answers(31 * GIB);
    let without = |key: &str| {
        let mut v = good.clone();
        let _ = v.as_object_mut().unwrap().remove(key);
        v
    };
    let old = json!(NOW - 121);
    for (says, answer) in [
        ("memory", without("taskmgr")),
        ("memory", without("kvm")),
        ("storage", without("volumes")),
        ("memory", with(good.clone(), "/kvm/hostStats", Value::Null)),
        (
            "memory",
            with(good.clone(), "/kvm/hostStats/totalUsedMem", Value::Null),
        ),
        (
            "memory",
            with(good.clone(), "/kvm/hostStats/totalUsedMem", json!(64 * GIB)),
        ),
        ("memory", with(good.clone(), "/taskmgr/mem", json!([]))),
        (
            "memory",
            with(good.clone(), "/taskmgr/mem/0/time", Value::Null),
        ),
        (
            "memory",
            with(good.clone(), "/taskmgr/mem/0/time", json!(NOW + 121)),
        ),
        ("memory", with(good.clone(), "/taskmgr/mem/0/time", old)),
        (
            "memory",
            with(good.clone(), "/taskmgr/mem/0/used_percent", json!(101)),
        ),
        ("storage", with(good.clone(), "/volumes/result", json!([]))),
        (
            "storage",
            with(good.clone(), "/volumes/result/0/total", json!(0)),
        ),
        (
            "storage",
            with(good.clone(), "/volumes/result/0/available", Value::Null),
        ),
        (
            "storage",
            with(good.clone(), "/volumes/result/1/name", json!("volume1")),
        ),
    ] {
        let mut ex = guard(&limits(), 31 * GIB);
        *ex.backend.answers.lock().unwrap() = answer.clone();
        let out = create(&mut ex, "key-a", "one", "web");
        refused(&out, RefusalCode::BackendError, says);
        assert!(ex.backend.sent.lock().unwrap().is_empty(), "{answer}");
        assert_eq!(ex.ownership, Ownership::default(), "{answer}");
    }
    // An answer that arrived too long ago is no better, whatever time the
    // sample in it carries.
    for (age, sampled, fits) in [(120, 120, true), (121, 60, false)] {
        let mut ex = guard(&limits(), 31 * GIB);
        ex.backend.age = age;
        let sampled = json!(NOW - sampled);
        *ex.backend.answers.lock().unwrap() = with(good.clone(), "/taskmgr/mem/0/time", sampled);
        let out = create(&mut ex, "key-a", "one", "web");
        assert_eq!(matches!(out, Outcome::Ok { .. }), fits, "{out:?}");
    }
}

#[test]
fn starts_and_other_growth_need_fresh_headroom_and_the_rest_does_not() {
    let mut ex = guard(&limits(), 31 * GIB);
    done(&create(&mut ex, "key-a", "one", "web"));
    done(&create(&mut ex, "key-a", "guest", "lab"));
    let none = Value::Null;
    done(&ask(&mut ex, "key-a", "compose.start", "one", &none));
    done(&ask(&mut ex, "key-a", "vm.start", "guest", &none));

    for (answer, code) in [
        (answers(10 * GIB), RefusalCode::QuotaExceeded),
        (json!({}), RefusalCode::BackendError),
    ] {
        *ex.backend.answers.lock().unwrap() = answer;
        let (before, sent) = (ex.ownership.clone(), ex.backend.sent.lock().unwrap().len());
        for (action, name, params) in [
            ("compose.start", "one", none.clone()),
            ("compose.update", "one", json!({"template": "big"})),
            ("vm.start", "guest", none.clone()),
            ("vm.snapshot", "guest", none.clone()),
        ] {
            let out = ask(&mut ex, "key-a", action, name, &params);
            refused(&out, code, "");
        }
        assert_eq!(ex.ownership, before);
        assert_eq!(ex.backend.sent.lock().unwrap().len(), sent);
    }
    // Making room never needs a reading, nor limits.
    ex.backend.limits = None;
    done(&ask(&mut ex, "key-a", "compose.status", "one", &none));
    done(&ask(&mut ex, "key-a", "compose.stop", "one", &none));
    done(&ask(&mut ex, "key-a", "compose.remove", "one", &none));
    assert!(
        !ex.ownership
            .reservations
            .contains_key("compose_project:one")
    );
    *ex.backend.answers.lock().unwrap() = answers(31 * GIB);
    let out = create(&mut ex, "key-a", "one", "web");
    refused(&out, RefusalCode::BackendError, "no capacity limits");
}

#[test]
fn an_unresolved_create_keeps_its_room() {
    let limits = with(limits(), "/max_memory_mib", json!(1024));
    let failed = |sent: bool| {
        let mut r = Refusal::new(RefusalCode::BackendError, "no answer");
        r.create_not_sent = !sent;
        r
    };
    let mut ex = guard(&limits, 31 * GIB);
    *ex.backend.next.lock().unwrap() = Some(failed(true));
    let out = create(&mut ex, "key-a", "one", "web");
    assert!(matches!(out, Outcome::Failed { .. }));
    let out = create(&mut ex, "key-b", "two", "web");
    refused(&out, RefusalCode::QuotaExceeded, "memory limit");

    // One that was never sent gives it back.
    let mut ex = guard(&limits, 31 * GIB);
    *ex.backend.next.lock().unwrap() = Some(failed(false));
    let _ = create(&mut ex, "key-a", "one", "web");
    assert_eq!(ex.ownership, Ownership::default());
    done(&create(&mut ex, "key-b", "two", "web"));
}

#[test]
fn an_update_needs_room_for_both_revisions_until_it_is_proven() {
    let to = json!({"template": "big"});
    // 1 GiB for the old revision and 2 for the new one.
    for (limit, fits) in [(3072, true), (3071, false)] {
        let limits = with(limits(), "/max_memory_mib", json!(limit));
        let mut ex = guard(&limits, 31 * GIB);
        done(&create(&mut ex, "key-a", "one", "web"));
        if !fits {
            let out = ask(&mut ex, "key-a", "compose.update", "one", &to);
            refused(&out, RefusalCode::QuotaExceeded, "memory limit");
            continue;
        }
        // Unresolved: both stay counted, so the last 1 GiB is not free.
        let refusal = Refusal::new(RefusalCode::BackendError, "no answer");
        *ex.backend.next.lock().unwrap() = Some(refusal);
        let _ = ask(&mut ex, "key-a", "compose.update", "one", &to);
        let out = create(&mut ex, "key-b", "two", "web");
        refused(&out, RefusalCode::QuotaExceeded, "memory limit");

        // Proven: only the new one counts.
        let mut ex = guard(&limits, 31 * GIB);
        done(&create(&mut ex, "key-a", "one", "web"));
        done(&ask(&mut ex, "key-a", "compose.update", "one", &to));
        let given = &ex.ownership.reservations["compose_project:one"];
        assert_eq!(given.memory_mib, 2048);
        done(&create(&mut ex, "key-b", "two", "web"));
    }
}

#[test]
fn a_running_vm_is_not_expected_to_take_its_memory_twice() {
    let entry = |state: &str, held: u64| {
        json!({"virName": "nas-guest", "status": state,
            "guestTotalMemory": 2 * GIB / 1024, "hostUsedMemory": held / 1024})
    };
    // The VM was given 2 GiB and `web` needs 1, beside the 8 that must stay.
    for (free, vms, fits) in [
        (9 * GIB, json!([entry("running", 2 * GIB)]), true),
        (9 * GIB - 1, json!([entry("running", 2 * GIB)]), false),
        // Holding more than it was given frees nothing for others.
        (9 * GIB - 1, json!([entry("running", 6 * GIB)]), false),
        // Half taken: the other half is still expected.
        (10 * GIB, json!([entry("running", GIB)]), true),
        (10 * GIB - 1, json!([entry("running", GIB)]), false),
        // Not running, or not to be told apart: all of it is.
        (11 * GIB, json!([entry("shutoff", 2 * GIB)]), true),
        (11 * GIB - 1, json!([entry("shutoff", 2 * GIB)]), false),
        (11 * GIB - 1, json!([entry("paused", 2 * GIB)]), false),
        (11 * GIB - 1, json!([]), false),
    ] {
        let mut ex = guard(&limits(), 31 * GIB);
        done(&create(&mut ex, "key-a", "guest", "lab"));
        *ex.backend.answers.lock().unwrap() = with(answers(free), "/kvm/vmList", vms.clone());
        let out = create(&mut ex, "key-b", "one", "web");
        assert_eq!(matches!(out, Outcome::Ok { .. }), fits, "{vms}: {out:?}");
    }
}

#[test]
fn a_later_edit_of_a_template_does_not_make_room() {
    let limits = with(limits(), "/max_memory_mib", json!(2048));
    let mut ex = guard(&limits, 31 * GIB);
    done(&create(&mut ex, "key-a", "one", "big"));
    let small = ex.backend.compose.templates[&id("web")].clone();
    let _ = ex.backend.compose.templates.insert(id("big"), small);
    let out = create(&mut ex, "key-b", "two", "web");
    refused(&out, RefusalCode::QuotaExceeded, "memory limit");
}

#[test]
fn something_managed_without_a_reservation_stops_all_growth() {
    let mut ex = guard(&limits(), 31 * GIB);
    done(&create(&mut ex, "key-a", "one", "web"));
    // As written by a guard from before it kept reservations.
    let mut old = serde_json::to_value(&ex.ownership).unwrap();
    let _ = old.as_object_mut().unwrap().remove("reservations").unwrap();
    ex.ownership = serde_json::from_value(old).unwrap();
    let out = create(&mut ex, "key-b", "two", "web");
    refused(&out, RefusalCode::Conflict, "no recorded reservation");
    done(&ask(
        &mut ex,
        "key-a",
        "compose.remove",
        "one",
        &Value::Null,
    ));
    done(&create(&mut ex, "key-b", "two", "web"));
}

#[test]
fn unusable_limits_are_refused() {
    let parse = |v: Value| serde_json::from_value::<CapacityConfig>(v).unwrap();
    assert_eq!(parse(limits()).validate(), Ok(()));
    for (field, value) in [
        ("/max_memory_mib", json!(0)),
        ("/max_cpu_millis", json!(0)),
        ("/memory_reserve_mib", json!(0)),
        ("/free_percent", json!(0)),
        ("/free_percent", json!(100)),
        ("/compose_volume", json!("volume2")),
    ] {
        let bad = parse(with(limits(), field, value));
        assert!(bad.validate().is_err(), "{field}");
    }
    for age in [0, 301] {
        let mut bad = parse(limits());
        bad.max_age_seconds = age;
        assert!(bad.validate().is_err());
    }
}
