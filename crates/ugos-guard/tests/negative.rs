//! Negative tests: forged ids and fields, kind confusion, privilege bypass,
//! and one refused receipt for every refusal.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use serde_json::{Value, json};
use ugos_guard::RefusalCode;
use ugos_guard::audit::{Phase, verify_chain};
use ugos_guard::executor::{Executor, GrantVerifier};
use ugos_guard::id::{ResourceKind, ResourceRef};
use ugos_guard::ownership::Managed;

use common::{
    AcceptGrants, Fake, code, count, create_vm, executor, executor_with, handle, id, req, vm_create,
};

fn start() -> Value {
    json!({"action": "vm.start"})
}

// --- forged identifiers ------------------------------------------------------

#[test]
fn lookalike_traversal_and_encoded_ids_are_refused() {
    let mut ex = executor();
    for (n, bad) in [
        "../dev-1",
        "dev-1/..",
        "dev/1",
        "dev\\1",
        "..",
        ".",
        "./dev-1",
        "%2e%2e",
        "dev%2F1",
        "dev-1\0",
        "dev-1\n",
        " dev-1",
        "dev\u{2011}1",         // non-breaking hyphen
        "dev-\u{0031}\u{0301}", // combining accent
        "d\u{0435}v-1",         // Cyrillic e
        "\u{ff44}ev-1",         // full-width d
        "dev-1\u{200b}",        // zero-width space
        "*",
        "dev-*",
        "~worker-a",
        "$HOME",
    ]
    .iter()
    .enumerate()
    {
        let rid = format!("r{n}");
        let out = handle(&mut ex, "key-a", &req(&rid, "vm", bad, vm_create()));
        assert_eq!(code(&out), Some(RefusalCode::InvalidRequest), "{bad:?}");
    }
    // A forged request id is refused the same way, and never reaches replay.
    let out = handle(&mut ex, "key-a", &req("../r", "vm", "dev-1", vm_create()));
    assert_eq!(code(&out), Some(RefusalCode::InvalidRequest));
    assert_eq!(ex.backend.calls(), Vec::<String>::new());
    assert_eq!(ex.ownership.managed.len(), 0);
}

#[test]
fn case_variants_are_other_resources_not_the_same_one() {
    let mut ex = executor();
    create_vm(&mut ex, "key-a", "r1", "dev-vm");
    for (n, variant) in ["DEV-VM", "Dev-vm", "dev-VM"].iter().enumerate() {
        // Another principal cannot reach worker-a's VM by a second spelling,
        let out = handle(
            &mut ex,
            "key-b",
            &req(&format!("b{n}"), "vm", variant, start()),
        );
        assert_eq!(code(&out), Some(RefusalCode::Unmanaged), "{variant}");
        // and worker-a cannot use one either.
        let out = handle(
            &mut ex,
            "key-a",
            &req(&format!("a{n}"), "vm", variant, start()),
        );
        assert_eq!(code(&out), Some(RefusalCode::Unmanaged), "{variant}");
    }
    assert_eq!(ex.backend.calls().len(), 1);
}

// --- forged fields -----------------------------------------------------------

#[test]
fn forged_principal_owner_and_privilege_fields_are_refused() {
    let mut ex = executor();
    create_vm(&mut ex, "key-b", "setup", "dev-b");
    let base = json!({
        "schema": 1,
        "request_id": "x",
        "resource": {"kind": "vm", "id": "dev-b"},
        "op": {"action": "vm.start"},
    });
    let mut forged = Vec::new();
    for (field, value) in [
        ("principal", json!("worker-b")),
        ("owner", json!("worker-b")),
        ("identity", json!("key-b")),
        ("roles", json!(["administrator"])),
        ("as", json!("owner")),
        ("force_all", json!(true)),
    ] {
        let mut v = base.clone();
        v[field] = value;
        forged.push(v);
    }
    let mut v = base.clone();
    v["resource"]["owner"] = json!("worker-a");
    forged.push(v);
    let mut v = base.clone();
    v["op"]["params"] = json!({"owner": "worker-a"});
    forged.push(v);
    let mut v = base.clone();
    v["op"] = json!({"action": "vm.stop", "params": {"force": true, "as": "owner"}});
    forged.push(v);
    let mut v = base;
    v["op"]["as"] = json!("owner");
    forged.push(v);

    for (n, mut v) in forged.into_iter().enumerate() {
        v["request_id"] = json!(format!("f{n}"));
        let out = handle(&mut ex, "key-a", &v.to_string());
        assert_eq!(code(&out), Some(RefusalCode::InvalidRequest), "{v}");
    }
    assert_eq!(ex.backend.calls().len(), 1, "only the setup ran");
}

// --- resource-kind confusion -------------------------------------------------

#[test]
fn an_action_never_applies_to_another_kind() {
    let mut ex = executor();
    create_vm(&mut ex, "key-a", "r0", "shared-name");
    for (n, (kind, op)) in [
        ("compose_project", json!({"action": "vm.start"})),
        ("container", json!({"action": "vm.start"})),
        ("vm_snapshot", json!({"action": "vm.retire"})),
        ("host", json!({"action": "vm.start"})),
        ("vm", json!({"action": "compose.start"})),
        ("vm", json!({"action": "telemetry.snapshot"})),
    ]
    .into_iter()
    .enumerate()
    {
        let out = handle(
            &mut ex,
            "key-a",
            &req(&format!("k{n}"), kind, "shared-name", op),
        );
        assert_eq!(code(&out), Some(RefusalCode::InvalidRequest), "{kind}");
    }
    // Owning vm:shared-name gives nothing on compose_project:shared-name.
    let out = handle(
        &mut ex,
        "key-a",
        &req(
            "k9",
            "compose_project",
            "shared-name",
            json!({"action": "compose.start"}),
        ),
    );
    assert_eq!(code(&out), Some(RefusalCode::Unmanaged));
    // An unknown kind does not parse.
    let out = handle(&mut ex, "key-a", &req("k10", "Vm", "shared-name", start()));
    assert_eq!(code(&out), Some(RefusalCode::InvalidRequest));
}

#[test]
fn a_record_entry_under_the_wrong_key_proves_nothing() {
    let mut ex = executor();
    // A hand-edited record: the entry stored under vm:dev-1 says it is a
    // Compose project of worker-a.
    let entry = Managed {
        resource: ResourceRef::new(ResourceKind::ComposeProject, id("dev-1")),
        owner: id("worker-a"),
        backend_id: None,
        template: None,
        created_at: 0,
        created_by_request: id("setup"),
    };
    let _ = ex.ownership.managed.insert("vm:dev-1".into(), entry);
    let out = handle(&mut ex, "key-a", &req("r1", "vm", "dev-1", start()));
    assert_eq!(code(&out), Some(RefusalCode::Conflict));
    assert_eq!(ex.backend.calls(), Vec::<String>::new());
}

// --- privilege bypass --------------------------------------------------------

#[test]
fn roles_cannot_be_exceeded() {
    let mut ex = executor();
    create_vm(&mut ex, "key-a", "s1", "dev-a");
    create_vm(&mut ex, "key-mgr", "s2", "dev-m");
    let cases = [
        (
            "key-obs",
            "vm",
            "dev-x",
            vm_create(),
            RefusalCode::RoleInsufficient,
        ),
        (
            "key-obs",
            "vm",
            "dev-a",
            start(),
            RefusalCode::RoleInsufficient,
        ),
        (
            "key-obs",
            "compose_project",
            "p",
            json!({"action": "compose.create", "params": {"template": "t"}}),
            RefusalCode::RoleInsufficient,
        ),
        (
            "key-a",
            "vm",
            "dev-a",
            json!({"action": "vm.revert", "params": {"snapshot": "s"}}),
            RefusalCode::RoleInsufficient,
        ),
        (
            "key-a",
            "vm",
            "dev-a",
            json!({"action": "vm.snapshot"}),
            RefusalCode::RoleInsufficient,
        ),
        // The resource manager may revert, but only its own.
        (
            "key-mgr",
            "vm",
            "dev-a",
            json!({"action": "vm.revert", "params": {"snapshot": "s"}}),
            RefusalCode::ForeignResource,
        ),
        (
            "key-mgr",
            "vm",
            "dev-a",
            json!({"action": "vm.retire"}),
            RefusalCode::ForeignResource,
        ),
        (
            "key-b",
            "vm",
            "dev-a",
            json!({"action": "vm.retire"}),
            RefusalCode::ForeignResource,
        ),
        (
            "key-b",
            "vm",
            "dev-a",
            vm_create(),
            RefusalCode::AlreadyExists,
        ),
        // Somebody else's resource with a grant attached is still foreign for
        // anyone but the administrator.
        (
            "key-b",
            "vm",
            "dev-m",
            start(),
            RefusalCode::ForeignResource,
        ),
    ];
    for (n, (key, kind, res, op, want)) in cases.into_iter().enumerate() {
        let out = handle(&mut ex, key, &req(&format!("p{n}"), kind, res, op.clone()));
        assert_eq!(code(&out), Some(want), "{key} {op}");
    }
    let mut with_grant: Value = serde_json::from_str(&req("g1", "vm", "dev-m", start())).unwrap();
    with_grant["grant"] = json!("forged");
    let out = handle(&mut ex, "key-b", &with_grant.to_string());
    assert_eq!(code(&out), Some(RefusalCode::ForeignResource));
    assert_eq!(ex.backend.calls().len(), 2, "only the two creates ran");
}

#[test]
fn the_administrator_needs_a_verified_grant_on_foreign_resources() {
    let mut ex = executor();
    create_vm(&mut ex, "key-a", "s1", "dev-a");
    let retire = json!({"action": "vm.retire"});
    let out = handle(
        &mut ex,
        "key-owner",
        &req("o1", "vm", "dev-a", retire.clone()),
    );
    assert_eq!(code(&out), Some(RefusalCode::GrantRequired));
    // A grant that does not verify is refused too (the default verifier
    // accepts nothing).
    let mut v: Value = serde_json::from_str(&req("o2", "vm", "dev-a", retire)).unwrap();
    v["grant"] = json!("not-a-real-grant");
    let out = handle(&mut ex, "key-owner", &v.to_string());
    assert_eq!(code(&out), Some(RefusalCode::GrantRequired));
    assert!(
        ex.ownership
            .get(&ResourceRef::new(ResourceKind::Vm, id("dev-a")))
            .is_some()
    );
    // The administrator's own resources need no grant.
    create_vm(&mut ex, "key-owner", "o3", "own-vm");
    let out = handle(
        &mut ex,
        "key-owner",
        &req("o4", "vm", "own-vm", json!({"action": "vm.retire"})),
    );
    assert_eq!(code(&out), None);
}

fn protect<G: GrantVerifier>(ex: &mut Executor<Fake, G>, kind: ResourceKind, name: &str) {
    let _ = ex
        .ownership
        .protected
        .insert(ResourceRef::new(kind, id(name)));
}

#[test]
fn the_protected_list_beats_every_role_and_every_grant() {
    let mut ex = executor_with(AcceptGrants);
    create_vm(&mut ex, "key-owner", "s1", "prod-db");
    create_vm(&mut ex, "key-a", "s2", "dev-a");
    protect(&mut ex, ResourceKind::Vm, "prod-db");
    protect(&mut ex, ResourceKind::Vm, "dev-a");
    protect(&mut ex, ResourceKind::Vm, "reserved-name");
    protect(&mut ex, ResourceKind::ComposeProject, "infra");
    let calls_before = ex.backend.calls().len();
    let mut n = 0;
    for key in ["key-obs", "key-a", "key-b", "key-mgr", "key-owner"] {
        for (kind, res, op) in [
            ("vm", "prod-db", start()),
            ("vm", "prod-db", json!({"action": "vm.retire"})),
            (
                "vm",
                "prod-db",
                json!({"action": "vm.revert", "params": {"snapshot": "s"}}),
            ),
            ("vm", "dev-a", json!({"action": "vm.stop", "params": {}})),
            ("vm", "reserved-name", vm_create()),
            (
                "compose_project",
                "infra",
                json!({"action": "compose.status"}),
            ),
            (
                "compose_project",
                "infra",
                json!({"action": "compose.remove"}),
            ),
        ] {
            for grant in [None, Some("accepted-by-the-test-verifier")] {
                n += 1;
                let mut v: Value =
                    serde_json::from_str(&req(&format!("p{n}"), kind, res, op.clone())).unwrap();
                if let Some(g) = grant {
                    v["grant"] = json!(g);
                }
                let out = handle(&mut ex, key, &v.to_string());
                assert_eq!(
                    code(&out),
                    Some(RefusalCode::ProtectedResource),
                    "{key} {kind}:{res} {op} grant={grant:?}"
                );
            }
        }
    }
    assert_eq!(ex.backend.calls().len(), calls_before);
}

#[test]
fn a_verified_grant_reaches_exactly_the_named_resource() {
    // With a verifier that accepts, the administrator acts on worker-a's VM,
    // and the record keeps worker-a as its owner.
    let mut ex = executor_with(AcceptGrants);
    create_vm(&mut ex, "key-a", "s1", "dev-a");
    let mut v: Value = serde_json::from_str(&req("o1", "vm", "dev-a", start())).unwrap();
    v["grant"] = json!("g");
    assert_eq!(code(&handle(&mut ex, "key-owner", &v.to_string())), None);
    let r = ResourceRef::new(ResourceKind::Vm, id("dev-a"));
    assert_eq!(ex.ownership.get(&r).unwrap().owner.as_str(), "worker-a");
    // A grant never helps a non-administrator, even with an accepting verifier.
    let mut v: Value = serde_json::from_str(&req("b1", "vm", "dev-a", start())).unwrap();
    v["grant"] = json!("g");
    assert_eq!(
        code(&handle(&mut ex, "key-b", &v.to_string())),
        Some(RefusalCode::ForeignResource)
    );
}

// --- every refusal is audited exactly once -----------------------------------

/// One request per refusal path, with the principal's key and the code.
fn refusal_cases() -> Vec<(&'static str, String, RefusalCode)> {
    let mut grant: Value = serde_json::from_str(&req("c13", "vm", "dev-a", start())).unwrap();
    grant["grant"] = json!("unverifiable");
    vec![
        (
            "nobody-key",
            req("c1", "vm", "dev-a", start()),
            RefusalCode::UnknownPrincipal,
        ),
        (
            "key a",
            req("c2", "vm", "dev-a", start()),
            RefusalCode::UnknownPrincipal,
        ),
        ("key-a", "not json".into(), RefusalCode::InvalidRequest),
        (
            "key-a",
            req("c4", "vm", "../x", start()),
            RefusalCode::InvalidRequest,
        ),
        (
            "key-a",
            json!({"schema": 2, "request_id": "c5", "resource": {"kind": "vm", "id": "dev-a"},
                   "op": {"action": "vm.start"}})
            .to_string(),
            RefusalCode::InvalidRequest,
        ),
        (
            "key-a",
            req("c6", "compose_project", "dev-a", start()),
            RefusalCode::InvalidRequest,
        ),
        (
            "key-a",
            req("s1", "vm", "dev-a", start()),
            RefusalCode::Replay,
        ),
        (
            "key-a",
            req("c8", "vm", "locked", start()),
            RefusalCode::ProtectedResource,
        ),
        (
            "key-obs",
            req("c9", "vm", "dev-a", start()),
            RefusalCode::RoleInsufficient,
        ),
        (
            "key-b",
            req("c10", "vm", "dev-a", vm_create()),
            RefusalCode::AlreadyExists,
        ),
        (
            "key-b",
            req("c11", "vm", "outside", vm_create()),
            RefusalCode::AlreadyExists,
        ),
        (
            "key-b",
            req("c12", "vm", "never-made", start()),
            RefusalCode::Unmanaged,
        ),
        ("key-owner", grant.to_string(), RefusalCode::GrantRequired),
        (
            "key-owner",
            req("c14", "vm", "dev-a", start()),
            RefusalCode::GrantRequired,
        ),
        (
            "key-b",
            req("c15", "vm", "dev-a", start()),
            RefusalCode::ForeignResource,
        ),
    ]
}

#[test]
fn every_refusal_path_writes_exactly_one_refused_receipt() {
    let mut ex = executor();
    create_vm(&mut ex, "key-a", "s1", "dev-a");
    protect(&mut ex, ResourceKind::Vm, "locked");
    let _ = ex
        .backend
        .existing
        .lock()
        .unwrap()
        .insert("vm:outside".into());

    let cases = refusal_cases();
    let mut seen = std::collections::BTreeSet::new();
    for (key, body, want) in cases {
        let before = ex.audit.receipts().len();
        let refused_before = count(&ex.audit, Phase::Refused);
        let out = handle(&mut ex, key, &body);
        assert_eq!(code(&out), Some(want), "{key} {body}");
        assert_eq!(ex.audit.receipts().len(), before + 1, "{key} {body}");
        assert_eq!(count(&ex.audit, Phase::Refused), refused_before + 1);
        let last = ex.audit.receipts().last().unwrap();
        assert!(!last.entry.ok);
        assert_eq!(last.entry.refusal.as_ref().unwrap().code, want);
        let _ = seen.insert(format!("{want:?}"));
    }
    assert!(seen.len() >= 9, "{seen:?}");
    verify_chain(ex.audit.receipts()).unwrap();
    assert_eq!(
        count(&ex.audit, Phase::Intent),
        1,
        "only the setup was attempted"
    );
    assert_eq!(ex.backend.calls().len(), 1);
}

#[test]
fn a_backend_that_cannot_answer_exists_is_one_refusal() {
    let mut ex2 = executor();
    ex2.backend = Fake {
        fail_exists: true,
        ..Fake::default()
    };
    let out = handle(&mut ex2, "key-a", &req("e1", "vm", "dev-z", vm_create()));
    assert_eq!(code(&out), Some(RefusalCode::BackendError));
    assert_eq!(ex2.audit.receipts().len(), 1);
    assert_eq!(count(&ex2.audit, Phase::Refused), 1);
}
