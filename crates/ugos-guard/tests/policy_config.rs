//! The role matrix as operator configuration.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use serde_json::json;
use ugos_guard::policy::{KNOWN_ACTIONS, Policy};
use ugos_guard::{Action, Role};

fn load(v: &serde_json::Value) -> Result<Policy, String> {
    Policy::from_json(&v.to_string()).map_err(|e| e.to_string())
}

/// The action names serde knows, read from its "expected one of" message, so
/// this test follows the enum without naming its parameters.
fn serde_action_names() -> BTreeSet<String> {
    let err = serde_json::from_value::<Action>(json!({"action": "\u{1}"}))
        .unwrap_err()
        .to_string();
    let list = err.split("expected one of").nth(1).expect(&err);
    list.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

#[test]
fn known_actions_match_the_action_enum() {
    let known: BTreeSet<String> = KNOWN_ACTIONS
        .iter()
        .map(|(n, _, _)| (*n).to_owned())
        .collect();
    assert_eq!(known, serde_action_names());
    // Where an action parses without parameters, its kind and class agree.
    for (name, kind, class) in KNOWN_ACTIONS {
        for v in [
            json!({"action": name}),
            json!({"action": name, "params": {}}),
        ] {
            if let Ok(a) = serde_json::from_value::<Action>(v) {
                assert_eq!(a.name(), *name);
                assert_eq!(a.resource_kind(), *kind, "{name}");
                assert_eq!(a.class(), *class, "{name}");
            }
        }
    }
}

#[test]
fn the_default_round_trips_and_validates() {
    let d = Policy::default();
    d.validate().unwrap();
    let text = serde_json::to_string(&d).unwrap();
    assert_eq!(Policy::from_json(&text).unwrap(), d);
}

#[test]
fn an_operator_matrix_loads() {
    let p = load(&json!({"roles": {
        "observer": ["inventory.list"],
        "dev_operator": ["inventory.list", "vm.create", "vm.start"]
    }}))
    .unwrap();
    assert_eq!(p.roles.len(), 2);
    assert!(!p.roles.contains_key(&Role::Administrator));
}

#[test]
fn unknown_action_names_are_refused_not_ignored() {
    for bad in [
        "vm.destroy",
        "VM.START",
        "vm.start ",
        "vm.*",
        "*",
        "",
        "docker.exec",
        "shell",
        "inventory.list\u{0}",
    ] {
        let err = load(&json!({"roles": {"dev_operator": ["vm.start", bad]}})).unwrap_err();
        assert!(err.contains("not an action"), "{bad:?}: {err}");
    }
}

#[test]
fn shape_errors_are_refused() {
    for bad in [
        json!({"roles": {"superuser": ["vm.start"]}}),
        json!({"roles": {"observer": ["inventory.list"]}, "default_role": "observer"}),
        json!({"roles": {"observer": "inventory.list"}}),
        json!({"roles": {"dev_operator": ["vm.start", "vm.start"]}}),
        json!({}),
    ] {
        assert!(load(&bad).is_err(), "loaded {bad}");
    }
}

#[test]
fn the_observer_may_only_read() {
    for change in ["vm.create", "vm.start", "compose.remove", "vm.revert"] {
        let err = load(&json!({"roles": {"observer": [change]}})).unwrap_err();
        assert!(err.contains("observer"), "{change}: {err}");
    }
    let _ =
        load(&json!({"roles": {"observer": ["compose.status", "telemetry.snapshot"]}})).unwrap();
}

#[test]
fn logs_are_for_the_roles_that_own_projects() {
    let roles = Policy::default().roles;
    let may = |r: Role| roles[&r].contains("compose.logs");
    assert!(!may(Role::Observer));
    assert!(may(Role::DevOperator) && may(Role::ResourceManager) && may(Role::Administrator));
}

#[test]
fn duplicate_role_keys_cannot_widen_permissions() {
    let raw = r#"{"roles":{"observer":["inventory.list"],"observer":["vm.create"]}}"#;
    assert!(Policy::from_json(raw).is_err());
}
