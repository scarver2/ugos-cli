use super::{check, group, lun, setting, target};
use crate::{
    Credentials,
    client::UgosClient,
    error::UgosError,
    test_support::{Mock, Route, Script, SecondKey, rsa_pem},
};
use serde_json::{Value, json};

async fn fixture(routes: &[(&str, Value)]) -> (Mock, UgosClient) {
    let mock = Mock::spawn_with(
        Script {
            requires_otp: false,
            first_public_key: rsa_pem().into(),
            second_public_key: SecondKey::Omit,
            token_id: String::new(),
            expire_once: false,
            advance_clock_to: None,
        },
        routes
            .iter()
            .map(|(path, data)| Route {
                suffix: (*path).into(),
                code: 200,
                data: data.clone(),
            })
            .collect(),
    );
    let client = UgosClient::connect_for_test(
        mock.base_url(),
        Credentials {
            username: "fixture".into(),
            password: "fixture".into(),
            otp: None,
            otp_secret: None,
        },
    )
    .await
    .unwrap();
    (mock, client)
}

fn writes(mock: &Mock) -> Vec<(String, String, Value)> {
    mock.all()
        .into_iter()
        .filter(|h| h.method != "GET")
        .filter_map(|h| {
            let (_, path) = h.path.split_once("/iscsi/")?;
            Some((h.method, path.to_owned(), h.body))
        })
        .collect()
}
fn refused<T>(result: crate::error::Result<T>, reason: &str) {
    assert!(
        matches!(result,Err(UgosError::Refused(message)) if message.contains(reason)),
        "expected refusal: {reason}"
    );
}
const TARGET: &str = "iscsi/target";
const LUN: &str = "iscsi/lun";
const GROUP: &str = "iscsi/group";
const SETTING: &str = "iscsi/setting";
fn target_spec() -> target::TargetSpec {
    target::TargetSpec {
        name: "alpha".into(),
        iqn: Some("iqn.test:a".into()),
        lun: "disk".into(),
        protection: target::Protection::None,
    }
}

#[tokio::test]
async fn predicted_target_resolves_lun_and_reads_back_id() {
    let (mock, c) = fixture(&[
        (
            "iscsi/target/predict",
            json!({"name":"unused","iqn":"iqn.test:b"}),
        ),
        (
            "iscsi/target/exist",
            json!({"name_exist":false,"iqn_exist":false}),
        ),
        (
            LUN,
            json!({"results":[{"id":8,"name":"disk","status":4,"targets":null}]}),
        ),
        (TARGET, json!({"results":[{"id":3,"name":"alpha"}]})),
    ])
    .await;
    let spec = target::TargetSpec {
        iqn: None,
        ..target_spec()
    };
    assert_eq!(target::create(&c, &spec).await.unwrap().id, 3);
    assert_eq!(mock.ending_with("iscsi/target/exist").len(), 2);
    assert_eq!(
        writes(&mock),
        [(
            "POST".into(),
            "target".into(),
            json!({"name":"alpha","iqn":"iqn.test:b","lun_id":8,"chap_type":"close","chap_info":{"type":0}})
        )]
    );
}

#[tokio::test]
async fn target_preflight_stops_before_creation() {
    for (exists, disk, reason) in [
        (json!({"name_exist":true}), json!({}), "exists already"),
        (json!({"iqn_exist":true}), json!({}), "in use"),
        (
            json!({}),
            json!({"name":"disk","targets":[{"target_id":3}]}),
            "mapped",
        ),
        (json!({}), json!({"name":"disk","status":2}), "not ready"),
        (json!({}), json!({"name":"disk"}), "default CHAP is off"),
    ] {
        let (mock, c) = fixture(&[
            ("iscsi/target/exist", exists),
            (LUN, json!({"results":[disk]})),
            (SETTING, json!({"type":0})),
        ])
        .await;
        let spec = target::TargetSpec {
            protection: target::Protection::Default,
            ..target_spec()
        };
        refused(target::create(&c, &spec).await, reason);
        assert_eq!(writes(&mock), []);
    }
}

#[tokio::test]
async fn connected_target_guards_risky_operations_but_allows_multi_conn() {
    let (mock,c)=fixture(&[(TARGET,json!({"results":[{"id":3,"name":"alpha","iqn":"iqn.test:a","chap_type":"custom","chap_info":{"type":2},"enable_data_crc":true},{"id":4,"status":7}]})),("iscsi/target/conn",json!({"results":[{"iqn":"iqn.test:host"}]}))]).await;
    let change = target::TargetChange {
        crc: Some((true, false)),
        ..Default::default()
    };
    refused(target::edit(&c, "4", &change, true).await, "busy");
    for result in [
        target::edit(&c, "3", &change, false).await,
        target::disable(&c, "alpha", false).await,
    ] {
        assert!(matches!(result, Err(UgosError::NeedsForce(_))));
    }
    for with_lun in [true, false] {
        assert!(matches!(
            target::delete(&c, "3", with_lun, false).await,
            Err(UgosError::NeedsForce(_))
        ));
    }
    let _ = target::edit(
        &c,
        "3",
        &target::TargetChange {
            multi_conn: Some(true),
            ..Default::default()
        },
        false,
    )
    .await
    .unwrap();
    assert_eq!(mock.ending_with("iscsi/target/conn").len(), 3);
    assert_eq!(
        writes(&mock),
        [(
            "PUT".into(),
            "target".into(),
            json!({"name":"alpha","iqn":"iqn.test:a","multi_conn":true,"chap_type":"custom","chap_info":{"type":2,"apply_now":false},"crc_info":{"enable_head_crc":false,"enable_data_crc":true,"apply_now":false}})
        )]
    );
}

#[tokio::test]
async fn target_enable_and_forced_disable_refresh_by_name() {
    let (mock, c) = fixture(&[(TARGET, json!({"results":[{"id":3,"name":"alpha"}]}))]).await;
    assert_eq!(target::enable(&c, "3").await.unwrap().name, "alpha");
    assert_eq!(target::disable(&c, "alpha", true).await.unwrap().id, 3);
    assert_eq!(mock.ending_with(TARGET).len(), 4);
    assert!(mock.ending_with("iscsi/target/conn").is_empty());
    assert_eq!(
        writes(&mock),
        [
            ("POST".into(), "target/enable".into(), json!({})),
            ("POST".into(), "target/disable".into(), json!({}))
        ]
    );
}

const GIB: i64 = 1 << 30;
#[tokio::test]
async fn lun_capacity_preflight_distinguishes_thick_and_thin() {
    let (mock,c)=fixture(&[(LUN,json!({"results":null})),("storage/volume/list",json!({"result":[{"label":"Pool","name":"v1","available":GIB,"ready_to_use":true},{"name":"small","available":GIB-1,"ready_to_use":true}]}))]).await;
    let mut spec = lun::LunSpec {
        name: "disk".into(),
        desc: String::new(),
        size: 2,
        unit: "GB",
        volume: "small".into(),
        thin: false,
    };
    refused(lun::create(&c, &spec, true).await, "less than");
    spec.volume = "Pool".into();
    refused(lun::create(&c, &spec, true).await, "thick");
    spec.thin = true;
    assert!(matches!(
        lun::create(&c, &spec, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    // An acknowledged POST alone is not proof of creation: the list stays empty.
    refused(lun::create(&c, &spec, true).await, "no LUN");
    assert_eq!(
        writes(&mock),
        [(
            "POST".into(),
            "lun".into(),
            json!({"name":"disk","desc":"","size":2,"size_type":"GB","volume_name":"v1","type":"thin"})
        )]
    );
}

#[tokio::test]
async fn lun_guards_damage_shrink_growth_and_mapped_delete() {
    let (mock,c)=fixture(&[(LUN,json!({"results":[{"id":1,"name":"disk","size":2*GIB,"targets":[{"target_name":"alpha"}]},{"id":2,"status":5},{"id":3,"name":"thick","type":"thick","volume_name":"v1","size":GIB}]})),("storage/volume/list",json!({"result":[{"name":"v1","available":GIB,"ready_to_use":true}]}))]).await;
    let mut change = lun::LunChange {
        size: Some((1, "GB")),
        ..Default::default()
    };
    refused(lun::edit(&c, "2", &change, true).await, "busy");
    refused(lun::delete(&c, "2", true).await, "busy");
    refused(lun::edit(&c, "1", &change, true).await, "smaller");
    change.size = Some((3, "GB"));
    refused(lun::edit(&c, "3", &change, true).await, "not enough");
    assert!(matches!(
        lun::edit(&c, "disk", &change, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    assert!(
        matches!(lun::delete(&c,"disk",false).await,Err(UgosError::NeedsForce(m)) if m.contains("mapped to alpha"))
    );
    assert_eq!(writes(&mock), []);
}

#[tokio::test]
async fn lun_custom_access_resolves_groups_and_preserves_tb_units() {
    let (mock,c)=fixture(&[(LUN,json!({"results":[{"id":1,"name":"disk","size":1_i64<<40,"size_type":"TB","enable_fua":true}]})),(GROUP,json!({"results":[{"id":9,"name":"hosts","desc":"lab"}]}))]).await;
    let change = |groups| lun::LunChange {
        access: Some(lun::Access::Groups(groups)),
        ..Default::default()
    };
    refused(
        lun::edit(&c, "1", &change(vec![]), true).await,
        "at least one",
    );
    refused(
        lun::edit(&c, "1", &change(vec![("hosts".into(), "x".into())]), true).await,
        "rw or ro",
    );
    let custom = change(vec![("hosts".into(), "ro".into())]);
    assert!(matches!(
        lun::edit(&c, "1", &custom, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    let _ = lun::edit(&c, "1", &custom, true).await.unwrap();
    assert_eq!(
        writes(&mock),
        [(
            "PUT".into(),
            "lun".into(),
            json!({"name":"disk","desc":"","size":1,"size_type":"TB","enable_fua":true,"access_type":"custom","group_access":[{"group_id":9,"group_name":"hosts","desc":"lab","access_mode":"ro"}]})
        )]
    );
}

#[tokio::test]
async fn setting_rejects_invalid_reserved_and_unconfirmed_ports() {
    let current = json!({"port":3260,"iqn_prefix":"iqn.test","type":1});
    let (mock, c) = fixture(&[
        (SETTING, current.clone()),
        ("iscsi/setting/portCheck", json!({"is_available":false})),
    ])
    .await;
    let port = |n| setting::SettingChange {
        port: Some(n),
        ..Default::default()
    };
    for n in [1000, 65536] {
        refused(setting::set(&c, &port(n), true).await, "1001 to 65535");
    }
    refused(setting::set(&c, &port(1001), true).await, "reserved");
    assert_eq!(mock.ending_with("iscsi/setting/portCheck").len(), 1);
    assert_eq!(writes(&mock), []);
    let (mock, c) = fixture(&[
        (SETTING, current),
        ("iscsi/setting/portCheck", json!({"is_available":true})),
    ])
    .await;
    assert!(matches!(
        setting::set(&c, &port(65535), false).await,
        Err(UgosError::NeedsForce(_))
    ));
    refused(setting::set(&c, &port(65535), true).await, "did not change");
    assert_eq!(
        writes(&mock),
        [(
            "POST".into(),
            "setting".into(),
            json!({"port":65535,"iqn_prefix":"iqn.test","chap_info":{"type":1}})
        )]
    );
}

#[tokio::test]
async fn setting_normalizes_prefix_and_guards_chap_changes() {
    let (mock, c) = fixture(&[(
        SETTING,
        json!({"port":3260,"iqn_prefix":"iqn.test","type":0}),
    )])
    .await;
    let mut change = setting::SettingChange {
        iqn_prefix: Some("IQN.Test".into()),
        chap: Some(setting::Chap::Off),
        port: None,
    };
    assert!(matches!(
        setting::set(&c, &change, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    assert_eq!(
        setting::set(&c, &change, true).await.unwrap().iqn_prefix,
        "iqn.test"
    );
    change.chap = Some(setting::Chap::Mutual {
        user: "host".into(),
        mutual_user: "peer".into(),
        password: "a1".repeat(6),
        mutual_password: "a1".repeat(6),
    });
    refused(setting::set(&c, &change, true).await, "must differ");
    assert!(mock.ending_with("iscsi/setting/portCheck").is_empty());
    assert_eq!(
        writes(&mock),
        [(
            "POST".into(),
            "setting".into(),
            json!({"port":3260,"iqn_prefix":"iqn.test","chap_info":{"type":0}})
        )]
    );
}

#[tokio::test]
async fn group_creation_rejects_bad_members_before_remote_check() {
    let (mock, c) = fixture(&[
        (GROUP, json!({"results":[{"name":"taken"}]})),
        (
            "iscsi/group/check",
            json!({"result":[{"iqn":"iqn.a","is_exist":true,"group_name":"taken"}]}),
        ),
    ])
    .await;
    refused(group::create(&c, "taken", "", &[]).await, "exists already");
    for list in [vec![], vec!["iqn.a".into(); 257]] {
        refused(group::create(&c, "hosts", "", &list).await, "1 to 256");
    }
    refused(
        group::create(&c, "hosts", "", &["iqn.a".into(), "IQN.A".into()]).await,
        "twice",
    );
    assert_eq!(writes(&mock), []);
    refused(
        group::create(&c, "hosts", "", &["iqn.a".into()]).await,
        "belongs to",
    );
    assert_eq!(
        writes(&mock),
        [(
            "POST".into(),
            "group/check".into(),
            json!({"iqns":["iqn.a"]})
        )]
    );
}

#[tokio::test]
async fn bound_groups_require_force_for_membership_and_deletion() {
    let (mock, c) = fixture(&[
        (
            GROUP,
            json!({"results":[{"id":7,"name":"hosts","initiator_iqns":["iqn.a","iqn.b"]}]}),
        ),
        (
            "iscsi/group/check",
            json!({"result":[{"iqn":"iqn.b","is_exist":true,"group_name":"hosts"}]}),
        ),
        (
            "iscsi/group/bind",
            json!({"result":[{"name":"disk"},{"name":null},{"name":"other"}]}),
        ),
    ])
    .await;
    let change = group::GroupChange {
        remove: vec!["IQN.A".into()],
        add: vec!["iqn.c".into()],
        ..Default::default()
    };
    assert!(
        matches!(group::edit(&c,"7",&change,false).await,Err(UgosError::NeedsForce(m)) if m.contains("disk, other"))
    );
    assert!(
        matches!(group::delete(&c,"hosts",false).await,Err(UgosError::NeedsForce(m)) if m.contains("disk, other"))
    );
    assert_eq!(
        writes(&mock),
        [(
            "POST".into(),
            "group/check".into(),
            json!({"iqns":["iqn.b","iqn.c"]})
        )]
    );
}

#[tokio::test]
async fn group_description_edit_checks_readback_without_membership_probe() {
    let (mock, c) = fixture(&[(
        GROUP,
        json!({"results":[{"id":7,"name":"hosts","initiator_iqns":["iqn.a"]}]}),
    )])
    .await;
    let change = group::GroupChange {
        desc: Some("lab".into()),
        ..Default::default()
    };
    refused(
        group::edit(&c, "hosts", &change, false).await,
        "did not change",
    );
    assert!(mock.ending_with("iscsi/group/bind").is_empty());
    assert_eq!(
        writes(&mock),
        [(
            "PUT".into(),
            "group".into(),
            json!({"name":"hosts","desc":"lab","iqns":["iqn.a"]})
        )]
    );
}

#[tokio::test]
async fn missing_group_after_acknowledgement_is_not_success() {
    let (mock, c) = fixture(&[
        (GROUP, json!({"results":null})),
        ("iscsi/group/check", json!({"result":[]})),
    ])
    .await;
    refused(
        group::create(&c, "hosts", "lab", &["iqn.a".into()]).await,
        "no group",
    );
    assert_eq!(
        writes(&mock),
        [
            (
                "POST".into(),
                "group/check".into(),
                json!({"iqns":["iqn.a"]})
            ),
            (
                "POST".into(),
                "group".into(),
                json!({"name":"hosts","desc":"lab","iqns":["iqn.a"]})
            )
        ]
    );
}

#[test]
fn names_iqns_and_chap_follow_the_web_ui() {
    assert!(check::name("tank-1_a").is_ok());
    assert!(check::name("a b").is_err());
    assert!(check::name(&"a".repeat(33)).is_err());
    assert!(check::name("").is_err());
    assert!(check::description("fine text").is_ok());
    assert!(check::description("no:colon").is_err());
    assert!(check::target_iqn("iqn.2025-03.com.ugreen:target-1.abc").is_ok());
    assert!(check::target_iqn("iqn with space").is_err());
    assert!(check::initiator_iqn("iqn.1991-05.com.microsoft:pc").is_ok());
    assert!(check::initiator_iqn(&"a".repeat(224)).is_err());
    assert!(check::chap_user("User1").is_ok());
    assert!(check::chap_user("toolongusername1").is_err());
    assert!(check::chap_password("abcdefghij12").is_ok());
    assert!(check::chap_password("short").is_err());
    assert!(check::chap_password("abcdefghij12345678").is_err());
}

#[test]
fn the_iqn_prefix_is_lowercased_and_limited() {
    assert_eq!(
        check::iqn_prefix("IQN.2025-03.Com.Ugreen").unwrap(),
        "iqn.2025-03.com.ugreen"
    );
    assert!(check::iqn_prefix("iqn_bad").is_err());
    assert!(check::iqn_prefix(&"a".repeat(96)).is_err());
}

#[test]
fn sizes_are_whole_units_of_gb_or_tb() {
    assert_eq!(check::size("10").unwrap(), (10, "GB"));
    assert_eq!(check::size("10G").unwrap(), (10, "GB"));
    assert_eq!(check::size("10gb").unwrap(), (10, "GB"));
    assert_eq!(check::size("2T").unwrap(), (2, "TB"));
    assert!(check::size("1.5T").is_err());
    assert!(check::size("0").is_err());
    assert!(check::size("5M").is_err());
    assert_eq!(check::bytes(1, "GB"), 1 << 30);
    assert_eq!(check::bytes(2, "TB"), 2 << 40);
}
