//! The `ugos-guard` binary end to end, offline.
//!
//! The configured NAS is `nas.invalid`, a name that never resolves, and every
//! request here is one the guard answers without signing in: refusals, a
//! disabled area and inventory, which comes from the guard's own record.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use ugos_guard::audit::{AuditLog, Entry, Phase};

const BIN: &str = env!("CARGO_BIN_EXE_ugos-guard");

struct Setup {
    dir: PathBuf,
    config: PathBuf,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn setup(name: &str) -> Setup {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ugos-guard-bin-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("config.json");
    let body = json!({
        "nas": {
            "host": "nas.invalid",
            "fingerprint": "00".repeat(32),
            "account": {"username": "guard", "uid": 1007, "role": "users"},
            "credentials_file": dir.join("credentials.json")
        },
        "state_dir": dir.join("state"),
        "identities": {"principals": {
            "key-worker-1": {"id": "worker-1", "roles": ["dev_operator"]},
            "key-watcher": {"id": "watcher", "roles": ["observer"]}
        }},
        "policy": serde_json::to_value(ugos_guard::policy::Policy::default()).unwrap(),
        "protected": [{"kind": "vm", "id": "keep-me"}]
    });
    fs::write(&config, body.to_string()).unwrap();
    let init = run(
        &["init-state", "--config", config.to_str().unwrap()],
        "",
        &[],
    );
    assert!(init.status.success(), "{init:?}");
    Setup { dir, config }
}

fn run(args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(BIN);
    let _ = command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        let _ = command.env(k, v);
    }
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn ask(setup: &Setup, identity: &str, request: &Value) -> Value {
    let config = setup.config.to_str().unwrap();
    let out = run(
        &["--config", config, "--identity", identity],
        &request.to_string(),
        &[],
    );
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

fn req(id: &str, resource: &Value, op: &Value) -> Value {
    json!({"schema": 1, "request_id": id, "resource": resource, "op": op})
}

fn host() -> Value {
    json!({"kind": "host", "id": "host"})
}

fn verify(setup: &Setup) -> (i32, Value) {
    let out = run(
        &["verify-audit", "--config", setup.config.to_str().unwrap()],
        "",
        &[],
    );
    (
        out.status.code().unwrap(),
        serde_json::from_slice(&out.stdout).unwrap(),
    )
}

#[test]
fn inventory_is_answered_from_the_record_with_receipts() {
    let s = setup("inventory");
    let r = ask(
        &s,
        "key-watcher",
        &req(
            "r1",
            &host(),
            &json!({"action": "inventory.list", "params": {"kind": "vm"}}),
        ),
    );
    assert_eq!(r["status"], "ok", "{r}");
    assert_eq!(r["result"], json!({"kind": "vm", "items": []}));
    assert!(r["receipt"].is_string());
    let (code, report) = verify(&s);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["receipts"], 2);
    assert_eq!(report["unfinished"], json!([]));
}

#[test]
fn pending_vm_is_reported_to_the_operator_but_absent_from_inventory() {
    let s = setup("pending");
    let vm = json!({"kind":"vm","id":"dev-1"});
    let record = json!({"managed":{"vm:dev-1":{
        "resource":vm, "owner":"watcher","created_at":1,"created_by_request":"pending-1"
    }},"protected":[]});
    fs::write(s.dir.join("state/ownership.json"), record.to_string()).unwrap();
    let (code, report) = verify(&s);
    assert_eq!(code, 3, "{report}");
    assert_eq!(
        report["pending_vms"],
        json!([{"resource":vm,"request_id":"pending-1","has_intent":false}])
    );
    let r = ask(
        &s,
        "key-watcher",
        &req(
            "r1",
            &host(),
            &json!({"action":"inventory.list","params":{"kind":"vm"}}),
        ),
    );
    assert_eq!(r["result"]["items"], json!([]), "{r}");
}

#[test]
fn a_closed_vm_and_a_missing_size_are_reported_to_the_operator() {
    let s = setup("unsettled");
    let size = json!({"memory_mib": 1, "cpu_millis": 1, "storage_mib": 1,
        "volumes_mib": 0, "overhead_mib": 0, "snapshots": 1, "volume": "volume1"});
    let vm = json!({"kind":"vm","id":"dev-1"});
    let settled = json!({"managed":{"vm:dev-1":{
        "resource":vm, "owner":"watcher","backend_id":"nas-1",
        "created_at":1,"created_by_request":"made-1"
    }},"protected":[],"reservations":{"vm:dev-1":size}});
    let file = s.dir.join("state/ownership.json");
    fs::write(&file, settled.to_string()).unwrap();
    let (code, report) = verify(&s);
    assert_eq!(code, 0, "{report}");

    let mut closed = settled.clone();
    closed["unsettled_vms"] = json!({"dev-1": "snap-1"});
    fs::write(&file, closed.to_string()).unwrap();
    let (code, report) = verify(&s);
    assert_eq!(code, 3, "{report}");
    assert_eq!(
        report["pending_vms"],
        json!([{"resource":vm,"request_id":"snap-1","has_intent":false,"unsettled":true}])
    );
    assert_eq!(report["without_reservation"], json!([]));

    let mut old = settled;
    let _ = old.as_object_mut().unwrap().remove("reservations").unwrap();
    fs::write(&file, old.to_string()).unwrap();
    let (code, report) = verify(&s);
    assert_eq!(code, 3, "{report}");
    assert_eq!(report["without_reservation"], json!(["vm:dev-1"]));
    assert_eq!(report["pending_vms"], json!([]));
}

#[test]
fn pending_project_is_reported_to_the_operator_but_absent_from_inventory() {
    let s = setup("pending-project");
    let project = json!({"kind":"compose_project","id":"dev-1"});
    let record = json!({"managed":{"compose_project:dev-1":{
        "resource":project, "owner":"watcher","created_at":1,"created_by_request":"pending-1"
    }},"protected":[]});
    fs::write(s.dir.join("state/ownership.json"), record.to_string()).unwrap();
    let (code, report) = verify(&s);
    assert_eq!(code, 3, "{report}");
    assert_eq!(
        report["pending_projects"],
        json!([{"resource":project,"request_id":"pending-1","has_intent":false}])
    );
    let r = ask(
        &s,
        "key-watcher",
        &req(
            "r1",
            &host(),
            &json!({"action":"inventory.list","params":{"kind":"compose_project"}}),
        ),
    );
    assert_eq!(r["result"]["items"], json!([]), "{r}");
}

#[test]
fn refusals_carry_their_code_and_a_receipt() {
    let s = setup("refusals");
    let vm = json!({"kind": "vm", "id": "dev-1"});
    let cases = [
        (
            "key-nobody",
            req("r1", &host(), &json!({"action": "diagnostics.run"})),
            "unknown_principal",
        ),
        (
            "key-watcher",
            req("r2", &vm, &json!({"action": "vm.start"})),
            "role_insufficient",
        ),
        (
            "key-worker-1",
            req("r3", &vm, &json!({"action": "vm.start"})),
            "unmanaged",
        ),
        (
            "key-worker-1",
            req(
                "r4",
                &json!({"kind": "vm", "id": "keep-me"}),
                &json!({"action": "vm.retire"}),
            ),
            "protected_resource",
        ),
        (
            "key-worker-1",
            req(
                "r5",
                &json!({"kind": "vm", "id": "../etc"}),
                &json!({"action": "vm.start"}),
            ),
            "invalid_request",
        ),
        (
            "key-worker-1",
            json!({"schema": 1, "request_id": "r6", "resource": vm, "op": {"action": "vm.start"}, "owner": "worker-1"}),
            "invalid_request",
        ),
        (
            "key-worker-1",
            req(
                "r7",
                &vm,
                &json!({"action": "vm.raw", "params": {"path": "/api"}}),
            ),
            "invalid_request",
        ),
        (
            "key-worker-1",
            req("r3", &vm, &json!({"action": "vm.start"})),
            "replay",
        ),
    ];
    let total = cases.len();
    for (identity, request, want) in cases {
        let r = ask(&s, identity, &request);
        assert_eq!(r["status"], "refused", "{request}: {r}");
        assert_eq!(r["refusal"]["code"], want, "{request}: {r}");
        assert!(r["receipt"].is_string(), "{r}");
    }
    let (code, report) = verify(&s);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["receipts"], total);
}

#[test]
fn a_disabled_area_is_refused_without_touching_the_nas() {
    let s = setup("disabled");
    let r = ask(
        &s,
        "key-worker-1",
        &req(
            "r1",
            &json!({"kind": "vm", "id": "dev-1"}),
            &json!({"action": "vm.create", "params": {"template": "tmpl"}}),
        ),
    );
    assert_eq!(r["refusal"]["code"], "backend_error", "{r}");
    assert!(
        r["refusal"]["message"]
            .as_str()
            .unwrap()
            .contains("disabled"),
        "{r}"
    );
}

#[test]
fn the_identity_is_never_taken_from_ssh_original_command() {
    let s = setup("ssh");
    let config = s.config.to_str().unwrap();
    let request = req(
        "r1",
        &json!({"kind": "vm", "id": "dev-1"}),
        &json!({"action": "vm.create", "params": {"template": "t"}}),
    );
    let out = run(
        &["--config", config, "--identity", "key-watcher"],
        &request.to_string(),
        &[("SSH_ORIGINAL_COMMAND", "ugos-guard --identity key-worker-1")],
    );
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    // The watcher may not create, whatever the client typed.
    assert_eq!(r["refusal"]["code"], "role_insufficient", "{r}");
}

#[test]
fn a_missing_identity_or_config_is_refused_without_detail() {
    let s = setup("missing");
    // Both refusals happen before stdin is read. Avoid racing child exit.
    let out = run(&["--config", s.config.to_str().unwrap()], "", &[]);
    assert!(out.status.success());
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r["refusal"]["code"], "unknown_principal", "{r}");

    let missing = s.dir.join("nope.json");
    let out = run(
        &[
            "--config",
            missing.to_str().unwrap(),
            "--identity",
            "key-watcher",
        ],
        "",
        &[],
    );
    assert!(out.status.success());
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r["refusal"]["code"], "backend_error", "{r}");
    // The requester learns nothing about where the guard keeps its files.
    assert!(!String::from_utf8_lossy(&out.stdout).contains("nope.json"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("nope.json"));
}

#[test]
fn verify_audit_reports_pending_compose_without_unfinished_intent() {
    let s = setup("pending-compose");
    let state = s.dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let project = json!({"kind":"compose_project","id":"pending"});
    let record = json!({"managed":{"compose_project:pending":{
        "resource":project, "owner":"watcher","created_at":1,"created_by_request":"pending-1"
    }},"protected":[]});
    fs::write(state.join("ownership.json"), record.to_string()).unwrap();
    let (code, report) = verify(&s);
    assert_eq!(code, 3, "{report}");
    assert_eq!(report["unfinished"], json!([]));
    assert_eq!(
        report["pending_projects"],
        json!([{"resource":project,"request_id":"pending-1","has_intent":false}])
    );
}

#[test]
fn an_unsettled_update_is_reported_to_the_operator_but_absent_from_inventory() {
    let s = setup("pending-update");
    let state = s.dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let project = json!({"kind":"compose_project","id":"web"});
    let record = json!({"managed":{"compose_project:web":{
        "resource":project, "owner":"watcher","created_at":1,"created_by_request":"made-1",
        "template":"web-r1", "backend_id":"{}"
    }},"protected":[],"updating_projects":{"web":{"request":"update-1","template":"web-r2"}}});
    fs::write(state.join("ownership.json"), record.to_string()).unwrap();
    let (code, report) = verify(&s);
    assert_eq!(code, 3, "{report}");
    assert_eq!(
        report["pending_projects"],
        json!([{"resource":project,"request_id":"update-1","has_intent":false,
            "update":{"from":"web-r1","to":"web-r2"}}])
    );
    let r = ask(
        &s,
        "key-watcher",
        &req(
            "r1",
            &host(),
            &json!({"action":"inventory.list","params":{"kind":"compose_project"}}),
        ),
    );
    assert_eq!(r["result"]["items"], json!([]), "{r}");
}

#[test]
fn verify_audit_reports_unfinished_intents_and_broken_chains() {
    let s = setup("verify");
    let state = s.dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let audit = state.join("audit.jsonl");
    let mut log = AuditLog::open(&audit).unwrap();
    let _ = log
        .append(Entry {
            at: 1,
            request_id: "r9".into(),
            principal: "worker-1".into(),
            action: "vm.start".into(),
            resource: "vm:dev-1".into(),
            phase: Phase::Intent,
            ok: true,
            cleanup_volumes: Vec::new(),
            log_read: None,
            refusal: None,
            grant: None,
        })
        .unwrap();
    let (code, report) = verify(&s);
    assert_eq!(code, 3, "{report}");
    assert_eq!(report["unfinished"][0]["request_id"], "r9");

    tamper(&audit);
    let (code, report) = verify(&s);
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["ok"], false);
    assert_eq!(report["broken_at"], 1);

    // And a request is refused rather than extending the broken chain.
    let r = ask(
        &s,
        "key-watcher",
        &req("r10", &host(), &json!({"action": "diagnostics.run"})),
    );
    assert_eq!(r["refusal"]["code"], "backend_error", "{r}");
    assert!(r["receipt"].is_null());
}

fn tamper(path: &Path) {
    let text = fs::read_to_string(path).unwrap();
    fs::write(path, text.replace("vm:dev-1", "vm:dev-2")).unwrap();
}

#[test]
fn initialization_is_explicit_and_cannot_reset_an_existing_log() {
    for missing in ["audit.jsonl", "ownership.json"] {
        let s = setup("init");
        let args = ["init-state", "--config", s.config.to_str().unwrap()];
        let _ = ask(
            &s,
            "key-watcher",
            &req(
                "first",
                &host(),
                &json!({"action":"inventory.list","params":{"kind":"vm"}}),
            ),
        );
        let path = s.dir.join("state/audit.jsonl");
        let log = fs::read(&path).unwrap();
        assert_ne!(log.len(), 0);
        assert!(!run(&args, "", &[]).status.success());
        assert_eq!(fs::read(&path).unwrap(), log);
        let lost = s.dir.join("state").join(missing);
        fs::remove_file(&lost).unwrap();
        assert!(!run(&args, "", &[]).status.success());
        assert_eq!(verify(&s).0, 1);
        assert!(!lost.exists());
    }
}
