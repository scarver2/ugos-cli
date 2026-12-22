//! Identity: the map the operator writes, the transport identity and the NAS
//! account the guard signs in as.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use serde_json::json;
use ugos_guard::RefusalCode;
use ugos_guard::principal::SessionAccount;
use ugos_guard::principal::{IdentityMap, NasAccountExpectation, NasRole, TransportIdentity};

use common::{identities, who};

fn map(principals: &serde_json::Value) -> Result<IdentityMap, String> {
    IdentityMap::from_json(&json!({ "principals": principals }).to_string())
        .map_err(|e| e.to_string())
}

#[test]
fn the_shipped_fixture_map_loads() {
    let m = identities();
    assert_eq!(m.principals.len(), 5);
    assert_eq!(m.resolve(&who("key-a")).unwrap().id.as_str(), "worker-a");
}

#[test]
fn duplicate_principal_ids_across_identities_are_refused() {
    let err = map(&json!({
        "key-1": {"id": "worker-a", "roles": ["dev_operator"]},
        "key-2": {"id": "worker-a", "roles": ["observer"]},
    }))
    .unwrap_err();
    assert!(err.contains("more than one identity"), "{err}");
}

#[test]
fn identities_differing_only_in_case_are_refused() {
    let err = map(&json!({
        "key-a": {"id": "worker-a", "roles": ["dev_operator"]},
        "KEY-A": {"id": "worker-b", "roles": ["dev_operator"]},
    }))
    .unwrap_err();
    assert!(err.contains("only in case"), "{err}");
}

#[test]
fn wildcard_default_and_malformed_identities_are_refused() {
    for bad in [
        "*",
        "",
        "default",
        "Default",
        "ANY",
        "anonymous",
        "root",
        "key a",
        "key/../a",
        "..",
        "-key",
        "key\u{0430}",
        "key\n",
    ] {
        let r = map(&json!({ bad: {"id": "worker-a", "roles": ["observer"]} }));
        assert!(r.is_err(), "identity {bad:?} loaded");
    }
}

#[test]
fn reserved_or_roleless_principals_and_second_admins_are_refused() {
    assert!(map(&json!({"key-1": {"id": "anyone", "roles": ["observer"]}})).is_ok());
    assert!(map(&json!({"key-1": {"id": "everyone", "roles": ["observer"]}})).is_err());
    assert!(map(&json!({"key-1": {"id": "worker-a", "roles": []}})).is_err());
    let err = map(&json!({
        "key-1": {"id": "owner", "roles": ["administrator"]},
        "key-2": {"id": "owner-2", "roles": ["administrator", "observer"]},
    }))
    .unwrap_err();
    assert!(err.contains("administrator"), "{err}");
}

#[test]
fn unknown_fields_and_roles_in_the_map_are_refused() {
    for bad in [
        json!({"principals": {"key-1": {"id": "w", "roles": ["observer"]}}, "default": "w"}),
        json!({"principals": {"key-1": {"id": "w", "roles": ["observer"], "admin": true}}}),
        json!({"principals": {"key-1": {"id": "w", "roles": ["superuser"]}}}),
        json!({"principals": {"key-1": {"id": "w/../x", "roles": ["observer"]}}}),
    ] {
        assert!(
            IdentityMap::from_json(&bad.to_string()).is_err(),
            "loaded {bad}"
        );
    }
}

#[test]
fn resolution_is_exact() {
    let m = identities();
    for forged in [
        "KEY-A", "Key-a", "key-a ", " key-a", "key-a\0", "key-", "key-a.", "worker-a", "owner", "*",
    ] {
        let err = m.resolve(&TransportIdentity(forged.into())).unwrap_err();
        assert_eq!(err.code, RefusalCode::UnknownPrincipal, "{forged:?}");
    }
}

#[test]
fn transport_identity_parse_follows_the_id_rules() {
    assert!(TransportIdentity::parse("worker-1").is_ok());
    for bad in ["", "*", "default", "a b", "a/b", "../a", "a\u{2010}b"] {
        let err = TransportIdentity::parse(bad).unwrap_err();
        assert_eq!(err.code, RefusalCode::UnknownPrincipal, "{bad:?}");
    }
}

// --- the NAS account ---------------------------------------------------------

/// A `user/current/user` answer, shaped as UGOS sends it, with synthetic values.
fn account(over: &serde_json::Value) -> SessionAccount {
    let mut v = json!({
        "username": "guard-svc",
        "uid": 1007,
        "description": "",
        "email": "g****c@example.org",
        "email_encrypted": "",
        "account_type": 0,
        "disabled": false,
        "role": "admin",
        "groups": [{"gid": 10, "name": "admin"}],
        "expire_time": -1,
        "expire_date": "",
        "is_expired": false,
        "enable_home_dir": false,
        "deny_change_pwd": true,
        "dir_quota": 0,
        "unit": 1,
        "some_field_the_guard_ignores": 7
    });
    for (k, val) in over.as_object().unwrap() {
        v[k] = val.clone();
    }
    serde_json::from_value(v).unwrap()
}

fn expect() -> NasAccountExpectation {
    serde_json::from_value(json!({"username": "guard-svc", "uid": 1007, "role": "admin"})).unwrap()
}

const NOW: u64 = 1_800_000_000;

#[test]
fn the_configured_account_passes() {
    expect().check(&account(&json!({})), NOW).unwrap();
    let in_future = account(&json!({"expire_time": 1_900_000_000, "expire_date": "2030-03-17"}));
    expect().check(&in_future, NOW).unwrap();
    let no_uid = NasAccountExpectation {
        uid: None,
        ..expect()
    };
    no_uid.check(&account(&json!({"uid": 1234})), NOW).unwrap();
}

#[test]
fn another_account_or_a_changed_one_is_refused() {
    for (over, why) in [
        (json!({"username": "Guard-svc"}), "another account"),
        (json!({"username": "guard-svc "}), "another account"),
        (json!({"username": ""}), "another account"),
        (json!({"username": "scarecrow"}), "another account"),
        (json!({"uid": 1008}), "uid"),
        (json!({"role": "users"}), "role"),
        (json!({"role": "Admin"}), "role"),
        (json!({"disabled": true}), "disabled"),
        (json!({"expire_time": 1}), "disabled"),
        (json!({"is_expired": true}), "expired"),
        (json!({"expire_time": 1_700_000_000}), "expired"),
    ] {
        let err = expect()
            .check(&account(&over), NOW)
            .unwrap_err()
            .to_string();
        assert!(err.contains(why), "{over}: {err}");
    }
}

#[test]
fn a_standard_account_can_be_required() {
    let e = NasAccountExpectation {
        role: NasRole::Users,
        ..expect()
    };
    e.check(&account(&json!({"role": "users"})), NOW).unwrap();
    assert!(e.check(&account(&json!({})), NOW).is_err());
}

#[test]
fn the_expectation_refuses_unknown_fields() {
    let r: Result<NasAccountExpectation, _> = serde_json::from_value(
        json!({"username": "guard-svc", "role": "admin", "skip_check": true}),
    );
    assert!(r.is_err());
}

#[test]
fn duplicate_transport_keys_cannot_replace_the_original_principal() {
    let raw = r#"{"principals":{"key-a":{"id":"a","roles":["observer"]},"key-a":{"id":"b","roles":["administrator"]}}}"#;
    assert!(IdentityMap::from_json(raw).is_err());
}

#[test]
fn missing_or_ambiguous_account_status_is_not_approval() {
    for key in [
        "uid",
        "username",
        "role",
        "disabled",
        "expire_time",
        "is_expired",
    ] {
        let mut v = json!({"username":"guard-svc","role":"admin","uid":1007,
                           "disabled":false,"expire_time":-1,"is_expired":false});
        let _ = v.as_object_mut().unwrap().remove(key);
        assert!(
            serde_json::from_value::<SessionAccount>(v).is_err(),
            "{key}"
        );
    }
    for time in [0, -2] {
        assert!(
            expect()
                .check(&account(&json!({"expire_time":time})), NOW)
                .is_err()
        );
    }
}
