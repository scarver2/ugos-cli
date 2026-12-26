use super::{DIR, fail, force, ok, refused, setup, trace};
use crate::{
    error::Result,
    ops::users::{self, UserChanges, UserRequest},
    test_support::Route,
};
use serde_json::{Value, json};
pub(super) const USERS: &str = "user/list";
const CURRENT: &str = "user/current/user";
const CHECK: &str = "user/check/delete";

pub(super) fn accounts(role: &str) -> Route {
    ok(
        USERS,
        json!({"list":[{"uid":17,"username":"lee","role":role,"description":"lab","enable_home_dir":true,"groups":[{"name":"team"}]}]}),
    )
}

fn request() -> UserRequest {
    UserRequest {
        name: "lee".into(),
        groups: vec!["team".into()],
        ..Default::default()
    }
}

#[tokio::test]
async fn creation_checks_name_seals_password_and_reads_membership() -> Result<()> {
    let (m, c) = setup(vec![accounts("users")]).await?;
    assert_eq!(
        users::create_user(&c, &request(), "fixture-only")
            .await?
            .uid,
        17
    );
    trace(
        &m,
        &["user/name/check", "verify/check", "user/create", USERS],
    );
    let body = &m.ending_with("/user/create")[0].body;
    assert_eq!(body["groups"], json!([{"name":"team"}]));
    assert!(body["password"].as_str().is_some_and(|v| v.len() > 100));
    Ok(())
}

#[tokio::test]
async fn taken_names_and_invalid_groups_stop_creation() -> Result<()> {
    let (m, c) = setup(vec![fail("user/name/check", 1007)]).await?;
    refused(
        users::create_user(&c, &request(), "dummy").await,
        "already exists",
    );
    trace(&m, &["user/name/check"]);
    let (m, c) = setup(vec![fail("user/create", 9999)]).await?;
    refused(
        users::create_user(&c, &request(), "dummy").await,
        "group names",
    );
    trace(&m, &["user/name/check", "verify/check", "user/create"]);
    let (_m, c) = setup(vec![accounts("admin")]).await?;
    refused(users::create_user(&c, &request(), "dummy").await, "role");
    Ok(())
}

#[tokio::test]
async fn editing_by_uid_preserves_groups_and_checks_description() -> Result<()> {
    for desc in ["lab", "other"] {
        let (m, c) = setup(vec![accounts("users")]).await?;
        let answer = users::update_user(
            &c,
            "17",
            &UserChanges {
                description: Some(desc.into()),
                ..Default::default()
            },
        )
        .await;
        if desc == "lab" {
            assert_eq!(answer?.username, "lee");
        } else {
            refused(answer, "description");
        }
        trace(&m, &[USERS, "user/edit", USERS]);
        let body = &m.ending_with("/user/edit")[0].body;
        assert_eq!(body["uid"], 17);
        assert_eq!(body["description"], desc);
        assert_eq!(body["groups"], json!([{"name":"team"}]));
        assert!(body.get("password").is_none());
    }
    Ok(())
}

#[tokio::test]
async fn self_and_only_admin_are_protected_even_with_force() -> Result<()> {
    for (uid, why) in [(17, "logged in"), (21, "only administrator")] {
        let (m, c) = setup(vec![accounts("admin"), ok(CURRENT, json!({"uid":uid}))]).await?;
        refused(users::delete_user(&c, "lee", true).await, why);
        refused(
            users::update_user(
                &c,
                "lee",
                &UserChanges {
                    role: Some("users".into()),
                    ..Default::default()
                },
            )
            .await,
            why,
        );
        let mut calls = vec![USERS, CURRENT];
        if uid != 17 {
            calls.push(USERS);
        }
        trace(&m, &calls.repeat(2));
    }
    Ok(())
}

fn deletion(check: Value, dir: Route) -> Vec<Route> {
    vec![
        accounts("users"),
        ok(CURRENT, json!({"uid":21})),
        ok(CHECK, check),
        dir,
    ]
}

#[tokio::test]
async fn safe_space_blocks_force_and_snapshots_require_it() -> Result<()> {
    let (m, c) = setup(deletion(json!({"safespace":true}), fail(DIR, 9999))).await?;
    refused(users::delete_user(&c, "lee", true).await, "safe space");
    trace(&m, &[USERS, CURRENT, CHECK]);
    let (m, c) = setup(deletion(json!({"snapshot":true}), fail(DIR, 9999))).await?;
    force(users::delete_user(&c, "lee", false).await, "snapshots");
    trace(&m, &[USERS, CURRENT, CHECK]);
    refused(users::delete_user(&c, "lee", true).await, "still there");
    trace(
        &m,
        &[
            USERS,
            CURRENT,
            CHECK,
            USERS,
            CURRENT,
            CHECK,
            "verify/check",
            "user/delete",
            USERS,
        ],
    );
    Ok(())
}

#[tokio::test]
async fn unreadable_or_populated_home_blocks_deletion_but_missing_does_not() -> Result<()> {
    for (dir, why) in [
        (fail(DIR, 9999), "cannot tell"),
        (ok(DIR, json!({"right_files":{"files":[{}]}})), "1 entry"),
    ] {
        let (m, c) = setup(deletion(json!({}), dir)).await?;
        force(users::delete_user(&c, "lee", false).await, why);
        trace(&m, &[USERS, CURRENT, CHECK, DIR]);
    }
    let (m, c) = setup(deletion(json!({}), fail(DIR, 1302))).await?;
    refused(users::delete_user(&c, "lee", false).await, "still there");
    trace(
        &m,
        &[
            USERS,
            CURRENT,
            CHECK,
            DIR,
            "verify/check",
            "user/delete",
            USERS,
        ],
    );
    assert_eq!(m.ending_with("/user/delete")[0].body, json!([17]));
    Ok(())
}
