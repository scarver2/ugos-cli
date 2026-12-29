#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unused_async_trait_impl
)]

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Mutex;

use serde_json::{Value, json};

use crate::audit::{AuditLog, Phase, verify_chain};
use crate::backend::{Backend, Context, Done};
use crate::executor::{Executor, NoGrants, Outcome};
use crate::id::{CanonicalId, ResourceKind, ResourceRef};
use crate::ownership::{Ownership, OwnershipFile};
use crate::policy::Policy;
use crate::principal::{IdentityMap, Principal, Role, TransportIdentity};
use crate::refusal::RefusalCode;

#[derive(Default)]
struct Fake {
    existing: Mutex<BTreeSet<String>>,
    calls: Mutex<Vec<String>>,
    fail: bool,
    disrupt_audit: Option<std::path::PathBuf>,
}

impl Backend for Fake {
    async fn reserve(
        &self,
        _: &crate::request::Request,
        _: &Ownership,
    ) -> Result<Option<crate::capacity::Reservation>, crate::Refusal> {
        Ok(None)
    }

    async fn exists(&self, resource: &ResourceRef) -> Result<bool, crate::Refusal> {
        Ok(self
            .existing
            .lock()
            .unwrap()
            .contains(&resource.to_string()))
    }

    async fn execute(&self, ctx: Context<'_>) -> Result<Done, crate::Refusal> {
        self.calls.lock().unwrap().push(format!(
            "{} {}",
            ctx.request.op.name(),
            ctx.request.resource
        ));
        if let Some(path) = &self.disrupt_audit {
            std::fs::rename(path, path.with_extension("saved")).unwrap();
            std::fs::create_dir(path).unwrap();
        }
        if self.fail {
            return Err(crate::Refusal::new(
                RefusalCode::BackendError,
                "nas said no",
            ));
        }
        Ok(Done {
            result: json!({"done": ctx.request.op.name()}),
            backend_id: Some(format!("nas-{}", ctx.request.resource.id)),
        })
    }
}

fn id(s: &str) -> CanonicalId {
    CanonicalId::parse(s).unwrap()
}

fn principal(name: &str, roles: &[Role]) -> Principal {
    Principal {
        id: id(name),
        roles: roles.iter().copied().collect(),
    }
}

fn executor(fake: Fake) -> Executor<Fake> {
    let mut identities = IdentityMap::default();
    for (key, p) in [
        ("key-a", principal("worker-a", &[Role::DevOperator])),
        ("key-b", principal("worker-b", &[Role::DevOperator])),
        ("key-obs", principal("watcher", &[Role::Observer])),
        ("key-admin", principal("owner", &[Role::Administrator])),
    ] {
        let _ = identities.principals.insert(key.into(), p);
    }
    Executor {
        identities,
        policy: Policy::default(),
        ownership: Ownership::default(),
        ownership_file: None,
        audit: AuditLog::in_memory(),
        backend: fake,
        grants: NoGrants,
        now: || 1_700_000_000,
    }
}

fn req(rid: &str, kind: &str, rid_res: &str, op: Value) -> String {
    let mut v = json!({
        "schema": 1,
        "request_id": rid,
        "resource": {"kind": kind, "id": rid_res},
    });
    v["op"] = op;
    v.to_string()
}

fn who(k: &str) -> TransportIdentity {
    TransportIdentity(k.into())
}

fn code(outcome: &Outcome) -> Option<RefusalCode> {
    match outcome {
        Outcome::Refused { refusal } | Outcome::Failed { refusal } => Some(refusal.code),
        Outcome::Ok { .. } => None,
    }
}

fn create_vm(ex: &mut Executor<Fake>, key: &str, rid: &str, vm: &str) -> Outcome {
    let body = req(
        rid,
        "vm",
        vm,
        json!({"action": "vm.create", "params": {"template": "tpl-1"}}),
    );
    futures_block(ex.handle(&who(key), &body)).outcome
}

fn futures_block<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn canonical_ids_refuse_paths_and_lookalikes() {
    for bad in [
        "",
        "../etc",
        "a/b",
        "a..b",
        ".hidden",
        "-flag",
        "a b",
        "vm\u{2010}1",
        "é",
        "a;rm",
    ] {
        assert!(
            CanonicalId::parse(bad).is_err(),
            "{bad:?} should be refused"
        );
    }
    assert!(CanonicalId::parse(&"a".repeat(129)).is_err());
    for good in ["vm-1", "A.b_c-9", "0abc"] {
        assert!(CanonicalId::parse(good).is_ok());
    }
}

#[test]
fn unknown_fields_and_hidden_privilege_are_refused() {
    let mut ex = executor(Fake::default());
    for body in [
        // A principal in the body is not a way in.
        json!({"schema":1,"request_id":"r1","resource":{"kind":"host","id":"nas"},
               "op":{"action":"diagnostics.run"},"principal":"owner"})
        .to_string(),
        // A hidden flag in the parameters.
        req(
            "r2",
            "vm",
            "vm-1",
            json!({"action":"vm.create","params":{"template":"tpl-1","privileged":true}}),
        ),
        // No raw passthrough action exists.
        req(
            "r3",
            "vm",
            "vm-1",
            json!({"action":"raw","params":{"path":"/kvm/manager/Delete"}}),
        ),
        // Wrong schema version.
        json!({"schema":2,"request_id":"r4","resource":{"kind":"host","id":"nas"},
               "op":{"action":"diagnostics.run"}})
        .to_string(),
        // Action on the wrong kind.
        req("r5", "compose_project", "p1", json!({"action":"vm.start"})),
        // Traversal in an id.
        req("r6", "vm", "../vm-1", json!({"action":"vm.start"})),
    ] {
        let r = futures_block(ex.handle(&who("key-a"), &body));
        assert_eq!(
            code(&r.outcome),
            Some(RefusalCode::InvalidRequest),
            "{body}"
        );
    }
    assert!(ex.backend.calls.lock().unwrap().is_empty());
}

#[test]
fn unknown_identity_is_refused_and_audited() {
    let mut ex = executor(Fake::default());
    let body = req("r1", "host", "nas", json!({"action":"diagnostics.run"}));
    let r = futures_block(ex.handle(&who("stranger"), &body));
    assert_eq!(code(&r.outcome), Some(RefusalCode::UnknownPrincipal));
    assert_eq!(ex.audit.receipts().len(), 1);
    assert_eq!(ex.audit.receipts()[0].entry.phase, Phase::Refused);
}

#[test]
fn owner_lifecycle_and_cross_principal_denial() {
    let mut ex = executor(Fake::default());
    assert!(matches!(
        create_vm(&mut ex, "key-a", "r1", "vm-a"),
        Outcome::Ok { .. }
    ));

    // worker-a may run its own VM; worker-b may not touch it, either way round.
    let start = |rid: &str| req(rid, "vm", "vm-a", json!({"action":"vm.start"}));
    let ok = futures_block(ex.handle(&who("key-a"), &start("r2")));
    assert!(matches!(ok.outcome, Outcome::Ok { .. }));
    let foreign = futures_block(ex.handle(&who("key-b"), &start("r3")));
    assert_eq!(code(&foreign.outcome), Some(RefusalCode::ForeignResource));

    assert!(matches!(
        create_vm(&mut ex, "key-b", "r4", "vm-b"),
        Outcome::Ok { .. }
    ));
    let back = req("r5", "vm", "vm-b", json!({"action":"vm.retire"}));
    let r = futures_block(ex.handle(&who("key-a"), &back));
    assert_eq!(code(&r.outcome), Some(RefusalCode::ForeignResource));

    // Retire by the owner removes it from the record.
    let retire = req("r6", "vm", "vm-a", json!({"action":"vm.retire"}));
    let r = futures_block(ex.handle(&who("key-a"), &retire));
    assert!(matches!(r.outcome, Outcome::Ok { .. }));
    assert!(
        ex.ownership
            .get(&ResourceRef::new(ResourceKind::Vm, id("vm-a")))
            .is_none()
    );

    // Now it is unmanaged: nobody may act on it.
    let again = req("r7", "vm", "vm-a", json!({"action":"vm.start"}));
    let r = futures_block(ex.handle(&who("key-a"), &again));
    assert_eq!(code(&r.outcome), Some(RefusalCode::Unmanaged));
    verify_chain(ex.audit.receipts()).unwrap();
}

#[test]
fn unmanaged_and_protected_resources_are_refused() {
    let mut ex = executor(Fake::default());
    let protected = ResourceRef::new(ResourceKind::Vm, id("protected-vm"));
    let _ = ex.ownership.protected.insert(protected);
    for (rid, vm, want) in [
        ("r1", "someone-elses-vm", RefusalCode::Unmanaged),
        ("r2", "protected-vm", RefusalCode::ProtectedResource),
    ] {
        let body = req(
            rid,
            "vm",
            vm,
            json!({"action":"vm.stop","params":{"force":true}}),
        );
        let r = futures_block(ex.handle(&who("key-admin"), &body));
        assert_eq!(code(&r.outcome), Some(want));
    }
    // Creating over a protected id is refused too.
    assert_eq!(
        code(&create_vm(&mut ex, "key-a", "r3", "protected-vm")),
        Some(RefusalCode::ProtectedResource)
    );
    assert!(ex.backend.calls.lock().unwrap().is_empty());
}

#[test]
fn create_never_adopts_an_existing_resource() {
    let fake = Fake::default();
    let _ = fake
        .existing
        .lock()
        .unwrap()
        .insert("vm:already-there".into());
    let mut ex = executor(fake);
    assert_eq!(
        code(&create_vm(&mut ex, "key-a", "r1", "already-there")),
        Some(RefusalCode::AlreadyExists)
    );
    assert!(ex.ownership.managed.is_empty());
}

#[test]
fn replay_is_refused() {
    let mut ex = executor(Fake::default());
    assert!(matches!(
        create_vm(&mut ex, "key-a", "r1", "vm-a"),
        Outcome::Ok { .. }
    ));
    assert_eq!(
        code(&create_vm(&mut ex, "key-a", "r1", "vm-other")),
        Some(RefusalCode::Replay)
    );
    // Even a refused request burns its id.
    let body = req("r2", "vm", "nope", json!({"action":"vm.start"}));
    let _ = futures_block(ex.handle(&who("key-a"), &body));
    let r = futures_block(ex.handle(&who("key-a"), &body));
    assert_eq!(code(&r.outcome), Some(RefusalCode::Replay));
}

#[test]
fn roles_bound_actions() {
    let mut ex = executor(Fake::default());
    // Observers read but never create.
    assert_eq!(
        code(&create_vm(&mut ex, "key-obs", "r1", "vm-o")),
        Some(RefusalCode::RoleInsufficient)
    );
    let read = req("r2", "host", "nas", json!({"action":"diagnostics.run"}));
    assert!(matches!(
        futures_block(ex.handle(&who("key-obs"), &read)).outcome,
        Outcome::Ok { .. }
    ));
    // A dev operator may not revert; that is the resource manager's.
    assert!(matches!(
        create_vm(&mut ex, "key-a", "r3", "vm-a"),
        Outcome::Ok { .. }
    ));
    let revert = req(
        "r4",
        "vm",
        "vm-a",
        json!({"action":"vm.revert","params":{"snapshot":"s1"}}),
    );
    let r = futures_block(ex.handle(&who("key-a"), &revert));
    assert_eq!(code(&r.outcome), Some(RefusalCode::RoleInsufficient));
}

#[test]
fn administrator_needs_a_grant_for_foreign_resources() {
    let mut ex = executor(Fake::default());
    assert!(matches!(
        create_vm(&mut ex, "key-a", "r1", "vm-a"),
        Outcome::Ok { .. }
    ));
    let stop = req("r2", "vm", "vm-a", json!({"action":"vm.stop","params":{}}));
    let r = futures_block(ex.handle(&who("key-admin"), &stop));
    assert_eq!(code(&r.outcome), Some(RefusalCode::GrantRequired));
    // With a grant but no verifier configured, still refused.
    let mut v: Value = serde_json::from_str(&req(
        "r3",
        "vm",
        "vm-a",
        json!({"action":"vm.stop","params":{}}),
    ))
    .unwrap();
    v["grant"] = json!("anything");
    let r = futures_block(ex.handle(&who("key-admin"), &v.to_string()));
    assert_eq!(code(&r.outcome), Some(RefusalCode::GrantRequired));
}

#[test]
fn failed_project_create_needs_positive_evidence_to_release_custody() {
    let mut ex = executor(Fake {
        fail: true,
        ..Fake::default()
    });
    let body = req(
        "r1",
        "compose_project",
        "test",
        json!({"action":"compose.create","params":{"template":"web"}}),
    );
    let out = futures_block(ex.handle(&who("key-a"), &body));
    assert_eq!(code(&out.outcome), Some(RefusalCode::BackendError));
    let pending = ex.ownership.managed.values().next().unwrap();
    assert!(pending.backend_id.is_none());
    let retry = body.replace("r1", "r2");
    assert_eq!(
        code(&futures_block(ex.handle(&who("key-a"), &retry)).outcome),
        Some(RefusalCode::AlreadyExists)
    );
    assert_eq!(ex.backend.calls.lock().unwrap().len(), 1);
}

#[test]
fn backend_failure_is_recorded_and_retains_pending_custody() {
    let mut ex = executor(Fake {
        fail: true,
        ..Fake::default()
    });
    let out = create_vm(&mut ex, "key-a", "r1", "vm-a");
    assert_eq!(code(&out), Some(RefusalCode::BackendError));
    assert!(matches!(out, Outcome::Failed { .. }));
    assert_eq!(ex.ownership.managed.len(), 1);
    assert!(
        ex.ownership
            .managed
            .values()
            .all(|m| m.backend_id.is_none())
    );
    let phases: Vec<Phase> = ex.audit.receipts().iter().map(|r| r.entry.phase).collect();
    assert_eq!(phases, [Phase::Intent, Phase::Outcome]);
    assert_eq!(ex.audit.unfinished().len(), 0);
}

#[test]
fn audit_chain_detects_tampering_and_survives_restart() {
    let dir = std::env::temp_dir().join(format!("ugos-guard-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let log = dir.join("audit.jsonl");
    let own = dir.join("ownership.json");
    {
        let mut ex = executor(Fake::default());
        ex.audit = AuditLog::open(&log).unwrap();
        ex.ownership_file = Some(OwnershipFile::new(&own));
        assert!(matches!(
            create_vm(&mut ex, "key-a", "r1", "vm-a"),
            Outcome::Ok { .. }
        ));
    }
    // A restarted guard sees the old ids and the old ownership.
    let mut ex = executor(Fake::default());
    ex.audit = AuditLog::open(&log).unwrap();
    ex.ownership = OwnershipFile::new(&own).load().unwrap();
    assert_eq!(
        code(&create_vm(&mut ex, "key-a", "r1", "vm-x")),
        Some(RefusalCode::Replay)
    );
    let stop = req("r2", "vm", "vm-a", json!({"action":"vm.stop","params":{}}));
    let r = futures_block(ex.handle(&who("key-b"), &stop));
    assert_eq!(code(&r.outcome), Some(RefusalCode::ForeignResource));
    drop(ex);

    // Editing one line breaks the chain, and a broken chain will not open.
    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, text.replacen("worker-a", "worker-b", 1)).unwrap();
    assert!(AuditLog::open(&log).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn interrupted_request_is_listed_as_unfinished() {
    let mut log = AuditLog::in_memory();
    let entry = crate::audit::Entry {
        at: 1,
        request_id: "r1".into(),
        principal: "worker-a".into(),
        action: "vm.retire".into(),
        resource: "vm:vm-a".into(),
        phase: Phase::Intent,
        ok: true,
        cleanup_volumes: Vec::new(),
        log_read: None,
        refusal: None,
        grant: None,
    };
    let _ = log.append(entry).unwrap();
    assert_eq!(log.unfinished().len(), 1);
}

#[test]
fn damaged_ownership_record_is_not_treated_as_empty() {
    let dir = std::env::temp_dir().join(format!("ugos-guard-own-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ownership.json");
    std::fs::write(&path, "{ not json").unwrap();
    assert!(OwnershipFile::new(&path).load().is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn create_is_on_record_before_the_nas_is_asked() {
    struct Peek {
        path: std::path::PathBuf,
        seen: Mutex<Option<bool>>,
    }
    impl Backend for Peek {
        async fn reserve(
            &self,
            _: &crate::request::Request,
            _: &Ownership,
        ) -> Result<Option<crate::capacity::Reservation>, crate::Refusal> {
            Ok(None)
        }

        async fn exists(&self, _: &ResourceRef) -> Result<bool, crate::Refusal> {
            Ok(false)
        }
        async fn execute(&self, ctx: Context<'_>) -> Result<Done, crate::Refusal> {
            let on_disk = OwnershipFile::new(&self.path).load().unwrap();
            *self.seen.lock().unwrap() = Some(on_disk.get(&ctx.request.resource).is_some());
            // The in-memory view handed over does not hold the reservation.
            assert!(ctx.ownership.get(&ctx.request.resource).is_none());
            Err(crate::Refusal::new(
                RefusalCode::BackendError,
                "nas said no",
            ))
        }
    }
    let dir = std::env::temp_dir().join(format!("ugos-guard-reserve-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ownership.json");
    let base = executor(Fake::default());
    let mut ex = Executor {
        identities: base.identities,
        policy: base.policy,
        ownership: Ownership::default(),
        ownership_file: Some(OwnershipFile::new(&path)),
        audit: AuditLog::in_memory(),
        backend: Peek {
            path: path.clone(),
            seen: Mutex::new(None),
        },
        grants: NoGrants,
        now: || 1_700_000_000,
    };
    let body = req(
        "r1",
        "vm",
        "vm-a",
        json!({"action":"vm.create","params":{"template":"tpl-1"}}),
    );
    let r = futures_block(ex.handle(&who("key-a"), &body));
    assert_eq!(code(&r.outcome), Some(RefusalCode::BackendError));
    assert_eq!(*ex.backend.seen.lock().unwrap(), Some(true));
    let pending = OwnershipFile::new(&path).load().unwrap();
    assert_eq!(pending, ex.ownership);
    assert!(pending.pending_vm_creates(&ex.audit).next().unwrap().1);
    assert_eq!(pending.managed.len(), 1);
    assert!(pending.managed.values().all(|m| m.backend_id.is_none()));
    let retry = body.replace("r1", "r2");
    assert_eq!(
        code(&futures_block(ex.handle(&who("key-a"), &retry)).outcome),
        Some(RefusalCode::AlreadyExists)
    );
    let mut restarted = executor(Fake::default());
    restarted.ownership = pending;
    restarted.ownership_file = Some(OwnershipFile::new(&path));
    assert_eq!(
        code(&create_vm(&mut restarted, "key-a", "r3", "vm-a")),
        Some(RefusalCode::AlreadyExists)
    );
    assert_eq!(
        code(&create_vm(&mut restarted, "key-a", "r4", "vm-b")),
        None
    );
    assert_eq!(OwnershipFile::new(&path).load().unwrap().managed.len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn project_intent_failure_restores_the_previous_ledger() {
    let dir = std::env::temp_dir().join(format!("ugos-project-intent-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut ex = executor(Fake::default());
    let path = dir.join("ownership.json");
    ex.ownership_file = Some(OwnershipFile::new(&path));
    let audit = dir.join("audit.jsonl");
    ex.audit = AuditLog::open(&audit).unwrap();
    std::fs::create_dir(&audit).unwrap();
    let body = req(
        "r1",
        "compose_project",
        "test",
        json!({"action":"compose.create","params":{"template":"web"}}),
    );
    let out = futures_block(ex.handle(&who("key-a"), &body));
    assert!(matches!(out.outcome, Outcome::Refused { .. }));
    assert!(ex.ownership.managed.is_empty());
    assert_eq!(OwnershipFile::new(&path).load().unwrap(), ex.ownership);
    assert!(ex.backend.calls.lock().unwrap().is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn intent_write_failure_keeps_reservation_in_memory_and_on_disk() {
    let dir = std::env::temp_dir().join(format!("ugos-guard-intent-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ownership.json");
    let mut ex = executor(Fake::default());
    ex.ownership_file = Some(OwnershipFile::new(&path));
    ex.audit = AuditLog::open(dir.join("absent").join("audit.jsonl")).unwrap();
    std::fs::create_dir(dir.join("absent").join("audit.jsonl")).unwrap();
    assert!(matches!(
        create_vm(&mut ex, "key-a", "r1", "vm-a"),
        Outcome::Refused { .. }
    ));
    assert!(ex.backend.calls.lock().unwrap().is_empty());
    assert_eq!(ex.ownership.managed.len(), 1);
    assert_eq!(OwnershipFile::new(&path).load().unwrap(), ex.ownership);
    assert!(!ex.ownership.pending_vm_creates(&ex.audit).next().unwrap().1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parser_values_stay_out_of_refusals_and_audit() {
    let mut ex = executor(Fake::default());
    let response = futures_block(ex.handle(&who("key-a"), r#"{"schema":"private-marker"}"#));
    assert_eq!(code(&response.outcome), Some(RefusalCode::InvalidRequest));
    assert!(
        !serde_json::to_string(&response)
            .unwrap()
            .contains("private-marker")
    );
    assert!(
        !serde_json::to_string(ex.audit.receipts())
            .unwrap()
            .contains("private-marker")
    );
}

#[test]
fn missing_outcome_fails_closed_until_audit_is_reopened() {
    let dir = std::env::temp_dir().join(format!("ugos-guard-outcome-{}", std::process::id()));
    let path = dir.join("audit.jsonl");
    let mut ex = executor(Fake {
        disrupt_audit: Some(path.clone()),
        ..Fake::default()
    });
    ex.audit = AuditLog::open(&path).unwrap();
    let out = create_vm(&mut ex, "key-a", "r1", "vm-a");
    assert!(matches!(out, Outcome::Failed { .. }));
    assert_eq!(ex.audit.unfinished().len(), 1);
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(path.with_extension("saved"), &path).unwrap();
    ex.backend.disrupt_audit = None;
    assert!(matches!(
        create_vm(&mut ex, "key-a", "r2", "vm-b"),
        Outcome::Refused { .. }
    ));
    assert_eq!(ex.backend.calls.lock().unwrap().len(), 1);
    let mut bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.pop(), Some(b'\n'));
    std::fs::write(&path, bytes).unwrap();
    assert!(AuditLog::open(&path).is_err());
    let _ = std::fs::remove_dir_all(dir);
}
