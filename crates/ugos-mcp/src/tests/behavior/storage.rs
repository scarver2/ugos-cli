use super::{Peer, get, json, param, parsed, post};
use crate::{nas_files as files, nas_recycle as recycle};

#[tokio::test]
async fn recycle_switches_are_separate_writes_with_verified_readback() {
    let set = "filemgr/setRecycleConf";
    let read = "filemgr/getRecycleConf";
    let state = json!({"desktop_recycle":false,"dir_recycle":true});
    let desktop = post(set, json!({"desktop_recycle":false}), json!({}));
    let peer = Peer::start(vec![
        desktop.clone(),
        post(set, json!({"dir_recycle":true}), json!({})),
        get(read, state.clone()),
        desktop,
        get(read, json!({"desktop_recycle":true})),
    ])
    .await;
    let c = &peer.client;
    assert_eq!(
        parsed(&recycle::config(c, &param(json!({"desktop":false,"folder":true}))).await),
        state
    );
    assert!(
        recycle::config(c, &param(json!({"desktop":false})))
            .await
            .contains("switches did not change")
    );
    peer.finish().await;
}

#[tokio::test]
async fn recycle_rejects_mixed_live_paths_even_with_force_then_restores_in_order() {
    let paths = json!({"paths":["/docs/#recycle/a","/docs/#recycle/b"]});
    let peer = Peer::start(vec![post(
        "filemgr/restoreRecycle",
        paths.clone(),
        json!({}),
    )])
    .await;
    let c = &peer.client;
    let mixed = param(json!({"paths":["/docs/#recycle/a","/docs/#recycle-old/b"],"force":true}));
    for result in [
        recycle::delete(c, &mixed).await,
        recycle::empty(c, &mixed).await,
        recycle::restore(c, &mixed).await,
    ] {
        assert!(
            result.contains("#recycle-old/b is not inside a recycle bin"),
            "{result}"
        );
    }
    assert_eq!(
        recycle::restore(c, &param(paths)).await,
        "Restored to where the files were deleted from"
    );
    peer.finish().await;
}

#[tokio::test]
async fn empty_root_codes_do_not_leak_into_path_requests() {
    let endpoint = "filemgr/emptyRecycleBin";
    let mut steps = Vec::new();
    let roots = [("personal", 2), ("common", 3), ("users", 4)];
    for (_, code) in roots {
        steps.push(post(
            endpoint,
            json!({"paths":[],"root_type":code}),
            json!({}),
        ));
    }
    steps.push(post(
        endpoint,
        json!({"paths":["/docs/#recycle"]}),
        json!({}),
    ));
    let peer = Peer::start(steps).await;
    for (root, _) in roots {
        assert_eq!(
            recycle::empty(&peer.client, &param(json!({"root":root,"force":true}))).await,
            "Emptying started"
        );
    }
    let p = param(json!({"root":"common","paths":["/docs/#recycle"],"force":true}));
    assert_eq!(recycle::empty(&peer.client, &p).await, "Emptying started");
    peer.finish().await;
}

#[tokio::test]
async fn monthly_plan_maps_utc_interval_and_returns_new_id() {
    let plans = "filemgr/taskPlanList";
    let body = json!({
        "task_name":"cleanup","cleaning_type":2,"interval":2,"interval_unit":5,
        "dynamic_task_time":"12:00:00","first_run_time":4_102_444_800_i64,
        "is_select_all":true,"share_ids":[],"user_ids":[]
    });
    let peer = Peer::start(vec![
        get(
            "filemgr/shares?is_dynamic=false&is_timer=false",
            json!({"share":[{"id":5,"name":"docs"}],"user":null}),
        ),
        get(plans, json!({"result":null})),
        post("filemgr/addPlan", body, json!({})),
        get(plans, json!({"result":[{"id":8,"is_select_all":true}]})),
        get(plans, json!({"result":[{"id":8,"is_select_all":true}]})),
    ])
    .await;
    let c = &peer.client;
    assert_eq!(
        parsed(&recycle::plan_choices(c).await),
        json!({"share":[{"id":5,"name":"docs"}],"user":[]})
    );
    let p = param(
        json!({"name":"cleanup","all":true,"first_run":"2100-01-01 00:00:00","every":2,"unit":"months"}),
    );
    assert_eq!(parsed(&recycle::plan_add(c, &p).await)["id"], 8);
    assert!(
        recycle::plan_add(c, &param(json!({"retention_days":7,"all":true})))
            .await
            .contains("plan for every bin exists")
    );
    peer.finish().await;
}

#[tokio::test]
async fn smb_status_includes_discovery_and_stop_observes_announcements() {
    let smb = get("file/smb/config", json!({"status":true}));
    let discovery = get("file/advanced/config", json!({"enableBonjourService":true}));
    let peer = Peer::start(vec![
        smb.clone(),
        discovery.clone(),
        smb,
        discovery,
        get("file/rsync/config", json!({"status":false})),
    ])
    .await;
    let c = &peer.client;
    let status = parsed(&files::status(c, &param(json!({"service":" SmB "}))).await);
    assert_eq!(status["running"], true);
    assert_eq!(status["discovery"]["enableBonjourService"], true);
    assert!(
        files::stop(c, &param(json!({"service":"smb"})))
            .await
            .starts_with("refused: Bonjour")
    );
    assert_eq!(
        parsed(&files::stop(c, &param(json!({"service":"rsync"}))).await),
        json!({"status":false})
    );
    peer.finish().await;
}

#[tokio::test]
async fn discovery_protects_offline_smb_and_roundtrips_time_machine_selection() {
    let path = "file/advanced/config";
    let config = |selected: bool| {
        json!({
            "sharedFileInfos":[{"id":7,"name":"docs","time_backup":selected}],
            "enableTimeMachine":selected
        })
    };
    let old = get(path, config(false));
    let smb = get("file/smb/config", json!({"status":false}));
    let body = json!({
        "enableWsdd2Service":false,"enableBonjourService":false,"enableUPnPService":false,
        "enableTimeMachine":true,
        "shareFolders":[{"fileId":7,"fileName":"docs","select":true}]
    });
    let peer = Peer::start(vec![
        old.clone(),
        old.clone(),
        smb.clone(),
        old,
        smb,
        post("file/advanced/start", body, json!({})),
        get(path, config(true)),
    ])
    .await;
    let c = &peer.client;
    assert_eq!(
        parsed(&files::discovery(c, &param(json!({}))).await)["enableTimeMachine"],
        false
    );
    assert!(
        files::discovery(c, &param(json!({"wsdd2":true})))
            .await
            .contains("SMB is off")
    );
    let result = parsed(&files::discovery(c, &param(json!({"time_machine":["docs"]}))).await);
    assert_eq!(result["sharedFileInfos"][0]["time_backup"], true);
    peer.finish().await;
}

#[tokio::test]
async fn smb_settings_convert_arrays_and_booleans_without_bypassing_force() {
    let path = "file/smb/config";
    let old = get(path, json!({"status":true,"smb_protocols":[2]}));
    let next = json!({
        "status":true,"smb_protocols":[2],"work_group":"WORKGROUP",
        "hide_share_dir_for_no_permission":true
    });
    let peer = Peer::start(vec![
        old.clone(),
        old,
        post("file/smb/start", next.clone(), json!({})),
        get(path, next.clone()),
    ])
    .await;
    let c = &peer.client;
    let p = param(json!({"service":"smb","settings":{"protocols":["smb1","smb2"]}}));
    let result = files::change(c, &p, false).await;
    assert!(result.starts_with("refused: SMB1"), "{result}");
    let p = param(json!({"service":"smb","settings":{"hide-unreadable":true}}));
    assert_eq!(parsed(&files::change(c, &p, false).await), next);
    peer.finish().await;
}
