use super::{DIR, fail, force, ok, refused, setup, trace};
use crate::{
    error::Result,
    ops::shares::{self, SettingsChange, ShareRequest},
    test_support::Route,
};
use serde_json::json;
const LIST: &str = "getShareList";
const INFO: &str = "getShareFolderInfo";
fn inventory() -> Route {
    ok(
        LIST,
        json!({"result":[{"id":8,"name":"Lab","path":"/vol/Lab"}]}),
    )
}

#[tokio::test]
async fn creation_selects_volume_and_rejects_case_insensitive_duplicates() -> Result<()> {
    let volume = || {
        ok(
            "getVolumes",
            json!({"result":[{"path":"/vol","name":"volume1"}]}),
        )
    };
    let req = ShareRequest {
        name: "lab".into(),
        quota: Some("2GB".into()),
        ..Default::default()
    };
    let (m, c) = setup(vec![volume(), inventory()]).await?;
    refused(shares::create_share(&c, &req).await, "already exists");
    trace(&m, &["getVolumes", LIST]);
    let (m, c) = setup(vec![
        volume(),
        ok(LIST, json!({"result":[]})),
        ok("createShareFolder", json!({"id":19,"path":"/vol/lab"})),
    ])
    .await?;
    assert_eq!(shares::create_share(&c, &req).await?.id, 19);
    trace(&m, &["getVolumes", LIST, "createShareFolder"]);
    Ok(())
}

#[tokio::test]
async fn quota_update_retains_visibility_and_checks_readback() -> Result<()> {
    for quota in [3, 6] {
        let (m,c)=setup(vec![inventory(),ok(INFO,json!({"id":8,"name":"Lab","quota":3,"unit":1,"network_places_hide":true,"volume":"/vol"}))]).await?;
        let res = shares::update_share(
            &c,
            "8",
            &SettingsChange {
                quota: Some((quota, 1)),
                ..Default::default()
            },
        )
        .await;
        if quota == 3 {
            assert_eq!(res?.name, "Lab");
        } else {
            refused(res, "quota");
        }
        trace(&m, &[LIST, INFO, "updateShareFolderInfo", INFO]);
        let body = &m.ending_with("/updateShareFolderInfo")[0].body;
        assert_eq!(body["id"], 8);
        assert_eq!(
            body["set_share_folder_info"],
            json!({"name":"Lab","quota":quota,"unit":1,"volume":"/vol","network_places_hide":true,"data_check":false})
        );
    }
    Ok(())
}

#[tokio::test]
async fn acl_resolves_groups_and_detects_ignored_rules() -> Result<()> {
    for (rule, mask) in [("read", 4), ("rw", 7)] {
        let (m, c) = setup(vec![
            inventory(),
            ok(
                "pathAcl",
                json!({"acls":[{"name":"team","select_permissions":5}]}),
            ),
        ])
        .await?;
        let res = shares::set_share_acl(&c, "Lab", &[format!("group:team={rule}")]).await;
        if mask == 4 {
            assert_eq!(res?.0.id, 8);
        } else {
            refused(res, "stays at read");
        }
        trace(&m, &[LIST, "pathAcl", "modifyPathAlc", "pathAcl"]);
        assert_eq!(
            m.ending_with("/modifyPathAlc")[0].body,
            json!({"path":"/vol/Lab","permissions":[{"type":"group","name":"team","permission_mask":mask,"is_admin":false}]})
        );
    }
    Ok(())
}

#[tokio::test]
async fn unknown_principal_never_reaches_acl_write() -> Result<()> {
    let (m, c) = setup(vec![inventory(), ok("pathAcl", json!({}))]).await?;
    refused(
        shares::set_share_acl(&c, "Lab", &["user:ghost=rw".into()]).await,
        "ghost",
    );
    trace(&m, &[LIST, "pathAcl"]);
    Ok(())
}

#[tokio::test]
async fn deletion_requires_empty_listing_or_force_and_confirms_absence() -> Result<()> {
    for (dir, why) in [
        (fail(DIR, 1302), "cannot tell"),
        (
            ok(DIR, json!({"right_files":{"files":[{},{}]}})),
            "2 entries",
        ),
    ] {
        let (m, c) = setup(vec![inventory(), dir]).await?;
        force(shares::delete_share(&c, "Lab", false).await, why);
        trace(&m, &[LIST, DIR]);
    }
    for forced in [true, false] {
        let (m, c) = setup(vec![
            inventory(),
            ok(DIR, json!({"right_files":{"files":null}})),
        ])
        .await?;
        refused(shares::delete_share(&c, "8", forced).await, "still there");
        let mut calls = vec![LIST];
        if !forced {
            calls.push(DIR);
        }
        calls.extend(["verify/check", "delSharedFolder", LIST]);
        trace(&m, &calls);
        assert_eq!(m.ending_with("/delSharedFolder")[0].method, "DELETE");
    }
    Ok(())
}
