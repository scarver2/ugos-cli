#![allow(clippy::unwrap_used)]
use super::*;
use crate::ops::policy::mock::{Step, delete, get, post, setup};

const GROUPS: &str = "group/list";
const USERS: &str = "user/list";
const INFO: &str = "group/info/17";
const GP: &str = "group/permission/17";
const UP: &str = "user/permission/8";
const CHECK: &str = "user/check/quota";
const QUOTA: &str = "user/quota/8";

fn group() -> Value {
    json!({"gid":17,"groupname":"blue","description":"first","users":[{"name":"sky"},{"name":"sea"}]})
}
fn groups() -> Step {
    get(GROUPS, json!({"list":[group()]}))
}
fn users() -> Step {
    get(
        USERS,
        json!({"list":[{"username":"sky","uid":8},{"username":"sea","uid":9},{"username":"ice","uid":10}]}),
    )
}

#[test]
fn names_count_characters_and_sizes_saturate() {
    assert!(check_group_name(&"猫".repeat(64)).is_ok());
    for name in ["RoOt", "ADMINISTRATOR", "a ", "123", "\tteam"] {
        assert!(matches!(check_group_name(name), Err(UgosError::Refused(_))));
    }
    assert_eq!(kib(i64::MAX, "TB").unwrap(), i64::MAX);
    assert_eq!(kib(0, "MB").unwrap(), 0);
}

#[tokio::test]
async fn creation_checks_name_description_duplicates_and_members_before_post() {
    let (c, m) = setup(vec![groups(), groups(), users()]).await;
    for (name, description, reason) in [
        ("admin", "", "system"),
        ("red", &"猫".repeat(65), "description"),
        ("blue", "", "exists"),
        ("red", "", "unknown"),
    ] {
        assert!(
            matches!(create_group(&c,name,description,&["unknown".into()]).await,Err(UgosError::Refused(s)) if s.contains(reason))
        );
    }
    m.finish().await;
}

#[tokio::test]
async fn creation_serializes_named_members_and_returns_assigned_id() {
    let description = "猫".repeat(64);
    let body = json!({
        "groupname":"blue", "description":description,
        "users":[{"name":"sky"},{"name":"sea"}]
    });
    let (c, m) = setup(vec![
        get(GROUPS, json!({"list":null})),
        users(),
        post("group/create", body),
        groups(),
    ])
    .await;
    let created = create_group(&c, "blue", &description, &["sky".into(), "sea".into()])
        .await
        .unwrap();
    assert_eq!(created.gid, 17);
    m.finish().await;
}

#[tokio::test]
async fn rename_preserves_description_deduplicates_and_accepts_reordered_readback() {
    let body = json!({
        "gid":17, "groupname":"green", "description":"first",
        "users":[{"name":"sea"},{"name":"ice"}]
    });
    let mut after = body.clone();
    after["users"].as_array_mut().unwrap().reverse();
    let (c, m) = setup(vec![
        groups(),
        get(INFO, group()),
        groups(),
        users(),
        post("group/edit", body),
        get(GROUPS, json!({"list":[after]})),
    ])
    .await;
    let change = GroupChange {
        name: Some("green".into()),
        description: None,
        add: vec!["sea".into(), "ice".into(), "ice".into()],
        remove: vec!["sky".into()],
    };
    assert_eq!(
        edit_group(&c, "17", &change).await.unwrap().groupname,
        "green"
    );
    m.finish().await;
}

#[tokio::test]
async fn edit_refuses_conflicts_missing_members_and_stale_readbacks() {
    let (c, m) = setup(vec![
        groups(),
        get(INFO, group()),
        get(GROUPS, json!({"list":[{"groupname":"red"}]})),
        groups(),
        get(INFO, group()),
        users(),
    ])
    .await;
    let rename = GroupChange {
        name: Some("red".into()),
        ..Default::default()
    };
    assert!(
        matches!(edit_group(&c,"blue",&rename).await,Err(UgosError::Refused(s)) if s.contains("exists"))
    );
    let add = GroupChange {
        add: vec!["missing".into()],
        ..Default::default()
    };
    assert!(
        matches!(edit_group(&c,"blue",&add).await,Err(UgosError::Refused(s)) if s.contains("missing"))
    );
    m.finish().await;
    for stale in [
        group(),
        json!({"groupname":"blue","description":"new","users":null}),
    ] {
        let expected =
            json!({"gid":17,"groupname":"blue","description":"new","users":group()["users"]});
        let (c, m) = setup(vec![
            groups(),
            get(INFO, group()),
            users(),
            post("group/edit", expected),
            get(GROUPS, json!({"list":[stale]})),
        ])
        .await;
        let change = GroupChange {
            description: Some("new".into()),
            ..Default::default()
        };
        assert!(
            matches!(edit_group(&c,"blue",&change).await,Err(UgosError::Refused(s)) if s.contains("did not change"))
        );
        m.finish().await;
    }
}

#[tokio::test]
async fn deletion_checks_members_force_and_disappearance() {
    let remove = || delete("group/delete", json!([17]));
    let (c, m) = setup(vec![
        groups(),
        groups(),
        remove(),
        groups(),
        groups(),
        remove(),
        get(GROUPS, json!({"list":[]})),
        get(
            GROUPS,
            json!({"list":[{"gid":17,"groupname":"blue","users":null}]}),
        ),
        remove(),
        get(GROUPS, json!({"list":[]})),
    ])
    .await;
    assert!(
        matches!(delete_group(&c,"17",false).await,Err(UgosError::NeedsForce(s)) if s.contains("2 members"))
    );
    assert!(
        matches!(delete_group(&c,"blue",true).await,Err(UgosError::Refused(s)) if s.contains("still there"))
    );
    delete_group(&c, "17", true).await.unwrap();
    delete_group(&c, "blue", false).await.unwrap();
    m.finish().await;
}

fn shares() -> Value {
    json!({"result":[{"name":"one","path":"/a"},{"name":"two","path":"/b"},{"name":"three","path":"/c"},{"name":"four","path":"/d"}]})
}

#[tokio::test]
async fn group_permissions_resolve_names_and_paths_and_accept_masked_codes() {
    let body = json!({"list":[
        {"path":"/a","permission":5},{"path":"/b","permission":7},
        {"path":"/c","permission":0},{"path":"/d","permission":-1}
    ]});
    let after = json!({"result":[
        {"name":"three","permission":0},{"path":"/b","permission":6},
        {"name":"one","permission":4},{"path":"/d","permission":-1}
    ]});
    let (c, m) = setup(vec![get(GP, shares()), post(GP, body), get(GP, after)]).await;
    let changes = [
        ("one".into(), Level::Read),
        ("/b".into(), Level::Write),
        ("three".into(), Level::None),
        ("/d".into(), Level::Inherit),
    ];
    assert_eq!(
        set_permissions(&c, Owner::Group(17), &changes)
            .await
            .unwrap()
            .len(),
        4
    );
    m.finish().await;
}

#[tokio::test]
async fn permission_preflight_rejects_empty_unknown_and_admin_read() {
    let (c, m) = setup(vec![
        get(GP, shares()),
        get(UP, shares()),
        get(USERS, json!({"list":[{"uid":8,"role":"admin"}]})),
    ])
    .await;
    assert!(matches!(
        set_permissions(&c, Owner::User(8), &[]).await,
        Err(UgosError::Refused(_))
    ));
    let mut changes = [("one".into(), Level::Write), ("absent".into(), Level::Read)];
    assert!(
        matches!(set_permissions(&c,Owner::Group(17),&changes).await,Err(UgosError::Refused(s)) if s.contains("absent"))
    );
    changes[1].0 = "two".into();
    assert!(
        matches!(set_permissions(&c,Owner::User(8),&changes).await,Err(UgosError::Refused(s)) if s.contains("administrator"))
    );
    m.finish().await;
}

#[tokio::test]
async fn user_permissions_require_matching_readback() {
    for code in [None, Some(7), Some(5)] {
        let after = code.map_or(Value::Null, |n| json!([{"name":"one","permission":n}]));
        let (c, m) = setup(vec![
            get(UP, shares()),
            users(),
            post(UP, json!({"list":[{"path":"/a","permission":5}]})),
            get(UP, json!({"result":after})),
        ])
        .await;
        let result = set_permissions(&c, Owner::User(8), &[("one".into(), Level::Read)]).await;
        if code == Some(5) {
            assert_eq!(result.unwrap()[0].permission, 5);
        } else {
            assert!(matches!(result,Err(UgosError::Refused(s)) if s.contains("one")));
        }
        m.finish().await;
    }
}

fn volumes() -> Step {
    get(
        QUOTA,
        json!({"btrfs":[{"path":"/data/a","max_value":1_048_576}],"ext4":[{"path":"/data/b","hard":1024}]}),
    )
}
#[tokio::test]
async fn quota_checks_support_volume_units_positive_limits_and_capacity() {
    let (c, m) = setup(vec![get(CHECK, json!({"result":false}))]).await;
    assert!(
        matches!(set_quota(&c,8,"a",None).await,Err(UgosError::Refused(s)) if s.contains("no quotas"))
    );
    m.finish().await;
    for (volume, n, unit, reason) in [
        ("missing", 1, "MB", "no volume"),
        ("a", 0, "MB", "above 0"),
        ("a", -1, "GB", "above 0"),
        ("a", 1, "KB", "unit"),
        ("a", 2, "MB", "holds"),
        ("a", i64::MAX, "TB", "holds"),
    ] {
        let (c, m) = setup(vec![get(CHECK, json!({"result":true})), volumes()]).await;
        assert!(
            matches!(set_quota(&c,8,volume,Some((n,unit))).await,Err(UgosError::Refused(s)) if s.contains(reason))
        );
        m.finish().await;
    }
}

#[tokio::test]
async fn quotas_use_kib_at_exact_capacity_and_zero_to_clear_ext4() {
    let (c, m) = setup(vec![
        get(CHECK, json!({})),
        volumes(),
        post(QUOTA, json!([{"path":"/data/a","hard":1024}])),
        get(QUOTA, json!({"btrfs":[{"path":"/data/a","hard":1024}]})),
        get(CHECK, json!({"result":true})),
        volumes(),
        post(QUOTA, json!([{"path":"/data/b","hard":0}])),
        get(
            QUOTA,
            json!({"btrfs":null,"ext4":[{"path":"/data/b","hard":0}]}),
        ),
    ])
    .await;
    assert_eq!(
        set_quota(&c, 8, "a", Some((1, "MB"))).await.unwrap().btrfs[0].hard,
        1024
    );
    assert_eq!(
        set_quota(&c, 8, "/data/b", None).await.unwrap().ext4[0].hard,
        0
    );
    m.finish().await;
}

#[tokio::test]
async fn quota_rejects_missing_or_wrong_readback_and_propagates_write_failure() {
    for after in [json!({}), json!({"ext4":[{"path":"/data/b","hard":1024}]})] {
        let (c, m) = setup(vec![
            get(CHECK, json!({})),
            volumes(),
            post(QUOTA, json!([{"path":"/data/b","hard":2_097_152}])),
            get(QUOTA, after),
        ])
        .await;
        assert!(
            matches!(set_quota(&c,8,"b",Some((2,"GB"))).await,Err(UgosError::Refused(s)) if s.contains("did not change"))
        );
        m.finish().await;
    }
    let (c, m) = setup(vec![
        get(CHECK, json!({})),
        volumes(),
        post(QUOTA, json!([{"path":"/data/b","hard":0}])).fail(403),
    ])
    .await;
    assert!(matches!(
        set_quota(&c, 8, "b", None).await,
        Err(UgosError::Api { code: 403, .. })
    ));
    m.finish().await;
}
