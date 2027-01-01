use super::{DIR, fail, force, ok, refused, setup, trace};
use crate::{
    error::{Result, UgosError},
    ops::recycle::{
        self, Place,
        plan::{self, Kind, PlanSpec},
    },
};
use serde_json::json;
const BINS: &str = "getRecycleList";
const SWITCH: &str = "switchRecycle";
const SET: &str = "setRecycleConf";
const GET: &str = "getRecycleConf";
const PLANS: &str = "taskPlanList";

#[tokio::test]
async fn switches_are_written_separately_and_only_requested_fields_verified() -> Result<()> {
    let (m, c) = setup(vec![ok(GET, json!({"desktop_recycle":true}))]).await?;
    assert!(
        recycle::set_conf(&c, Some(true), Some(false))
            .await?
            .desktop_recycle
    );
    trace(&m, &[SET, SET, GET]);
    let writes = m.ending_with(SET);
    assert_eq!(writes[0].body, json!({"desktop_recycle":true}));
    assert_eq!(writes[1].body, json!({"dir_recycle":false}));
    refused(
        recycle::set_conf(&c, None, Some(true)).await,
        "did not change",
    );
    trace(&m, &[SET, SET, GET, SET, GET]);
    Ok(())
}

#[tokio::test]
async fn failed_first_write_aborts_second_switch_and_readback() -> Result<()> {
    let (m, c) = setup(vec![fail(SET, 9999)]).await?;
    assert!(matches!(
        recycle::set_conf(&c, Some(true), Some(true)).await,
        Err(UgosError::Api { code: 9999, .. })
    ));
    trace(&m, &[SET]);
    Ok(())
}

#[tokio::test]
async fn admin_only_is_sent_for_share_bins_not_personal_bins() -> Result<()> {
    let (m,c)=setup(vec![ok(BINS,json!({"recycle_shares":[{"name":"Lab","path":"/Lab","status":true}],"recycle_users":[{"user_id":17,"path":"/lee","recycle_path":"/lee/#recycle","status":true}]}))]).await?;
    assert_eq!(
        recycle::switch(&c, "Lab", true, Some(false), false)
            .await?
            .path,
        "/Lab"
    );
    assert_eq!(
        recycle::switch(&c, "/lee/#recycle", true, Some(true), false)
            .await?
            .user_id,
        17
    );
    trace(&m, &[BINS, SWITCH, BINS, BINS, SWITCH, BINS]);
    let writes = m.ending_with(SWITCH);
    assert_eq!(
        writes[0].body,
        json!({"path":"/Lab","status":true,"allow_only_admin_recycle":false})
    );
    assert_eq!(writes[1].body, json!({"path":"/lee","status":true}));
    Ok(())
}

#[tokio::test]
async fn nonempty_bins_require_force_and_stale_status_is_rejected() -> Result<()> {
    let (m,c)=setup(vec![ok(BINS,json!({"recycle_shares":[{"name":"Lab","path":"/Lab","status":true,"recycle_not_empty":true}]}))]).await?;
    refused(recycle::find(&c, "ghost").await, "ghost");
    force(
        recycle::switch(&c, "Lab", false, None, false).await,
        "holds files",
    );
    trace(&m, &[BINS, BINS]);
    refused(
        recycle::switch(&c, "Lab", false, None, true).await,
        "did not change",
    );
    trace(&m, &[BINS, BINS, BINS, SWITCH, BINS]);
    Ok(())
}

#[tokio::test]
async fn listing_decodes_files_and_distinguishes_null_from_malformed() -> Result<()> {
    let (m, c) = setup(vec![ok(
        DIR,
        json!({"right_files":{"files":[{"name":"notes","size":91}]}}),
    )])
    .await?;
    for place in [
        Place::Common,
        Place::Personal,
        Place::Users,
        Place::Path("/Lab/#recycle".into()),
    ] {
        let files = recycle::list(&c, &place).await?;
        assert_eq!(files[0].size, 91);
        assert_eq!(files[0].name, "notes");
    }
    trace(&m, &[DIR; 4]);
    let (_m, c) = setup(vec![ok(DIR, json!({"right_files":{"files":null}}))]).await?;
    assert_eq!(recycle::list(&c, &Place::Common).await?, []);
    let (_m, c) = setup(vec![ok(DIR, json!({"right_files":{"files":42}}))]).await?;
    assert!(matches!(
        recycle::list(&c, &Place::Users).await,
        Err(UgosError::Json(_))
    ));
    Ok(())
}

#[tokio::test]
async fn mixed_paths_and_unconfirmed_deletions_never_reach_api() -> Result<()> {
    let (m, c) = setup(vec![]).await?;
    let paths = ["/Lab/#recycle/x".into(), "/Lab/#recycle-old/y".into()];
    refused(
        recycle::list(&c, &Place::Path("/Lab".into())).await,
        "not inside",
    );
    refused(recycle::restore(&c, &[]).await, "at least one");
    refused(recycle::restore(&c, &paths).await, "#recycle-old");
    refused(
        recycle::delete_forever(&c, &paths, true).await,
        "#recycle-old",
    );
    refused(
        recycle::empty(&c, &paths, Some(&Place::Common), true).await,
        "#recycle-old",
    );
    force(
        recycle::delete_forever(&c, &paths[..1], false).await,
        "cannot be undone",
    );
    force(
        recycle::empty(&c, &[], Some(&Place::Users), false).await,
        "for good",
    );
    trace(&m, &[]);
    Ok(())
}

#[tokio::test]
async fn restore_and_empty_distinguish_explicit_paths_from_roots() -> Result<()> {
    let (m, c) = setup(vec![]).await?;
    let paths = ["/Lab/#recycle/x".into(), "/Lab/#recycle/y".into()];
    recycle::restore(&c, &paths).await?;
    recycle::empty(&c, &paths, Some(&Place::Common), true).await?;
    recycle::empty(&c, &[], Some(&Place::Users), true).await?;
    recycle::delete_forever(&c, &paths, true).await?;
    trace(
        &m,
        &[
            "restoreRecycle",
            "emptyRecycleBin",
            "emptyRecycleBin",
            "delPaths",
        ],
    );
    let writes = m.ending_with("emptyRecycleBin");
    assert_eq!(writes[0].body, json!({"paths":paths}));
    assert_eq!(writes[1].body, json!({"paths":[],"root_type":4}));
    assert_eq!(
        m.ending_with("restoreRecycle")[0].body,
        json!({"paths":paths})
    );
    Ok(())
}

fn spec() -> PlanSpec {
    PlanSpec {
        name: "cleanup".into(),
        kind: Kind::Retention { days: 3 },
        time: "12:00:00".into(),
        all: false,
        shares: vec![8],
        users: vec![17],
    }
}

#[tokio::test]
async fn global_plan_and_unknown_ids_block_writes() -> Result<()> {
    let (m, c) = setup(vec![ok(
        PLANS,
        json!({"result":[{"id":3,"is_select_all":true}]}),
    )])
    .await?;
    refused(plan::add(&c, &spec(), 1).await, "every bin");
    refused(plan::edit(&c, 9, &spec(), 1).await, "no plan 9");
    refused(plan::remove(&c, 9).await, "no plan 9");
    trace(&m, &[PLANS; 3]);
    Ok(())
}

#[tokio::test]
async fn plan_mutations_verify_ids_and_send_retention_targets() -> Result<()> {
    let (m, c) = setup(vec![ok(
        PLANS,
        json!({"result":[{"id":3,"task_name":"cleanup"}]}),
    )])
    .await?;
    refused(plan::add(&c, &spec(), 100).await, "no plan was made");
    assert_eq!(plan::edit(&c, 3, &spec(), 100).await?.task_name, "cleanup");
    refused(plan::remove(&c, 3).await, "still there");
    trace(
        &m,
        &[
            PLANS,
            "addPlan",
            PLANS,
            PLANS,
            "editScheduledTask",
            PLANS,
            PLANS,
            "rmPlan",
            PLANS,
        ],
    );
    let body = &m.ending_with("editScheduledTask")[0].body;
    assert_eq!(body["id"], 3);
    assert_eq!(body["share_ids"], json!([8]));
    assert_eq!(body["user_ids"], json!([17]));
    assert_eq!(body["first_run_time"], 100 + 3 * 86400);
    assert_eq!(m.ending_with("rmPlan")[0].method, "DELETE");
    Ok(())
}
