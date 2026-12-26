use super::{Peer, Value, get, json, param, parsed, post};
use crate::nas_docker as docker;

fn inventory(size: u32) -> Value {
    post(
        "docker/container/ContainerListV2",
        json!({"pageNum":1,"pageSize":size}),
        json!({"result":[{"name":"db","containerId":"abc1"},{"name":"web","containerId":"abc2"}]}),
    )
}

#[tokio::test]
async fn stats_and_image_usage_join_by_id() {
    let peer = Peer::start(vec![
        inventory(100),
        post(
            "docker/container/ShowContainerDetailListV2",
            json!({"pageNum":1,"pageSize":100}),
            json!({"result":[{"containerId":"abc2","cpuUsage":3.5}]}),
        ),
        post(
            "docker/image/ShowLocalImageV2",
            json!({"pageNum":1,"pageSize":500}),
            json!({"result":[{"imageId":"a","imageRef":"one"},{"imageId":"b","imageRef":"two"}]}),
        ),
        post(
            "docker/image/QueryAllContaners",
            json!({"list":[{"imageId":"a","imageRef":"one"},{"imageId":"b","imageRef":"two"}]}),
            json!({"result":[{"imageId":"b","names":["web","db"]}]}),
        ),
    ])
    .await;
    let rows = parsed(&docker::containers(&peer.client).await);
    assert_eq!(rows[0]["container"]["name"], "db");
    assert_eq!(rows[0].get("stats"), Some(&Value::Null));
    assert_eq!(rows[1]["stats"]["cpuUsage"], 3.5);
    let images = parsed(&docker::images(&peer.client).await);
    assert_eq!(images[0]["used_by"], json!([]));
    assert_eq!(images[1]["used_by"], json!(["web", "db"]));
    peer.finish().await;
}

#[tokio::test]
async fn tail_preserves_partial_line_and_server_cut_flag() {
    let step = post(
        "docker/container/ShowContainerLogs",
        json!({"containerId":"a"}),
        json!({"result":{"message":"old\nβ\nlast","upperLimit":true}}),
    );
    let peer = Peer::start(vec![step.clone(), step]).await;
    for (lines, want) in [(2, "β\nlast"), (0, "")] {
        assert_eq!(
            parsed(&docker::log(&peer.client, "a", lines).await),
            json!({"log":want,"cut_by_ugos":true})
        );
    }
    peer.finish().await;
}

#[tokio::test]
async fn oplog_defaults_filters_and_empty_page() {
    let path = "docker/log/PageSearchLogs";
    let defaults = json!({
        "pageNum":1,"pageSize":50,"operator":"","level":0,"content":"","createTimeSort":"desc"
    });
    let filtered = json!({
        "pageNum":3,"pageSize":2,"operator":"sam","level":2,"content":"pull","createTimeSort":"asc"
    });
    let peer = Peer::start(vec![
        post(path, defaults, json!({"logs":null,"total":0})),
        post(
            path,
            filtered,
            json!({"logs":[{"operator":"sam"}],"total":5}),
        ),
        get("docker/log/GetAllOperator", json!({"result":["sam"]})),
    ])
    .await;
    let c = &peer.client;
    assert_eq!(
        parsed(&docker::oplog(c, &param(json!({}))).await),
        json!({"entries":[],"total":0})
    );
    let query = param(json!({
        "page":3,"limit":2,"user":"sam","failed":true,"contains":"pull","oldest_first":true
    }));
    let result = parsed(&docker::oplog(c, &query).await);
    assert_eq!(result["total"], 5);
    assert_eq!(result["entries"][0]["operator"], "sam");
    assert_eq!(parsed(&docker::oplog_users(c).await), json!(["sam"]));
    for input in [json!({"page":0}), json!({"limit":0})] {
        assert!(docker::oplog(c, &param(input)).await.contains("start at 1"));
    }
    peer.finish().await;
}

#[tokio::test]
async fn network_lookup_filters_detached_members_and_rejects_ambiguous_ids() {
    let list = get(
        "docker/network/ShowLocalList",
        json!({"result":[{"networkId":"123","networkName":"first"},{"networkId":"124","networkName":"second"}]}),
    );
    let peer = Peer::start(vec![
        get("docker/network/ShowLocalList", json!({"result":null})),
        list.clone(),
        list,
        get(
            "docker/network/ShowLocalContainerAndNetwork?networkId=124",
            json!({"result":[{"flag":false},{"flag":true,"containerName":"web"}]}),
        ),
    ])
    .await;
    let c = &peer.client;
    assert_eq!(parsed(&docker::networks(c).await), json!([]));
    assert!(
        docker::network(c, &param(json!({"name":"12"})))
            .await
            .contains("matches several networks")
    );
    let result = parsed(&docker::network(c, &param(json!({"name":"second"}))).await);
    assert_eq!(result["network"]["networkId"], "124");
    assert_eq!(result["members"].as_array().unwrap().len(), 1);
    assert_eq!(result["members"][0]["containerName"], "web");
    peer.finish().await;
}

#[tokio::test]
async fn terminals_resolve_name_and_protect_connected_session() {
    let list = get(
        "docker/container/GetTerminalList?containerId=abc2&processCheck=true",
        json!({"result":[{"uuid":"session","state":1}]}),
    );
    let peer = Peer::start(vec![
        inventory(1000),
        list.clone(),
        inventory(1000),
        list.clone(),
        inventory(1000),
        list,
        post(
            "docker/container/DelTerminal",
            json!({"containerId":"abc2","uuid":"session"}),
            json!({}),
        ),
        get(
            "docker/container/GetTerminalList?containerId=abc2&processCheck=true",
            json!({"result":null}),
        ),
    ])
    .await;
    let c = &peer.client;
    assert_eq!(
        parsed(&docker::terminals(c, &param(json!({"id":"web"}))).await)[0]["uuid"],
        "session"
    );
    let mut request: docker::TerminalRmParam = param(json!({"id":"abc2","uuid":"session"}));
    assert!(
        docker::terminal_rm(c, &request)
            .await
            .starts_with("refused: someone is connected")
    );
    request.force = true;
    assert_eq!(
        docker::terminal_rm(c, &request).await,
        "Ended terminal session"
    );
    peer.finish().await;
}

#[tokio::test]
async fn exec_stops_before_opening_a_terminal_for_ambiguous_or_missing_ids() {
    let peer = Peer::start(vec![inventory(1000), inventory(1000)]).await;
    for (id, reason) in [
        ("abc", "matches several containers"),
        ("absent", "no container"),
    ] {
        let p: docker::ExecParam = param(json!({"id":id,"command":"unused"}));
        assert_eq!(p.timeout_seconds, 60);
        assert!(docker::exec(&peer.client, &p).await.contains(reason));
    }
    peer.finish().await;
}

#[tokio::test]
async fn update_schedule_preserves_days_and_requires_matching_readback() {
    let config = "docker/user/GetContainerImageUpdateConfig";
    let old = json!({"isPlan":true,"planSettings":{"date":"05:30","day":[2,5],"planType":2},"updateReminder":true});
    let mut wanted = old.clone();
    wanted["planSettings"]["date"] = json!("23:59");
    wanted["updateReminder"] = json!(false);
    let read = get(config, old);
    let write = post(
        "docker/user/SetContainerImageUpdateConfig",
        wanted.clone(),
        json!({}),
    );
    let peer = Peer::start(vec![
        read.clone(),
        read.clone(),
        write.clone(),
        read.clone(),
        read,
        write,
        get(config, wanted.clone()),
    ])
    .await;
    let c = &peer.client;
    assert!(
        docker::updates_set(c, &param(json!({"time":"24:00"})))
            .await
            .contains("HH:MM")
    );
    let p = param(json!({"time":"23:59","reminder":false}));
    assert!(
        docker::updates_set(c, &p)
            .await
            .contains("settings did not change")
    );
    assert_eq!(parsed(&docker::updates_set(c, &p).await), wanted);
    peer.finish().await;
}
#[tokio::test]
async fn update_counts_are_independent_of_named_matches() {
    let projects = json!({
       "projectName":"",
       "projectFilter":{"projectStatusFilter":[],"projectTypeFilter":[],"projectHasUpFilter":[]},
       "projectSort":{"projectSortEnum":1,"projectSortOrder":0}
    });
    let peer = Peer::start(vec![
        get(
            "docker/container/GetUpdateContainerCount",
            json!({"result":4}),
        ),
        get("docker/compose/GetUpdateProjectCount", json!({"result":2})),
        inventory(500),
        post(
            "docker/container/ShowContainerDetailListV2",
            json!({"pageNum":1,"pageSize":500}),
            json!({"result":[{"containerId":"abc1","imgHasUpdate":true}]}),
        ),
        post(
            "docker/compose/GetProjectListV3",
            projects,
            json!({"list":[{"name":"current"},{"name":"stack","imgHasUpdate":true}]}),
        ),
        get(
            "docker/user/GetContainerImageUpdateConfig",
            json!({"updateReminder":true}),
        ),
    ])
    .await;
    let result = parsed(&docker::updates(&peer.client).await);
    assert_eq!(result["container_count"], 4);
    assert_eq!(result["project_count"], 2);
    assert_eq!(result["containers"], json!(["db"]));
    assert_eq!(result["projects"], json!(["stack"]));
    assert_eq!(result["config"]["updateReminder"], true);
    peer.finish().await;
}

#[tokio::test]
async fn network_warnings_only_append_project_matches_and_ignore_failed_checks() {
    let path = "docker/network/ShowLocalList";
    let networks = get(
        path,
        json!({"result":[
           {"networkName":"app_default","driver":"bridge","ipv4Subnet":"10.22.2.0/24"},
           {"networkName":"apple_default","driver":"bridge","ipv4Subnet":"10.22.2.0/24"}
        ]}),
    );
    let interfaces = get(
        "network/iface/list",
        json!({"ifaces":[{
           "interface":"lan","ipv4":{"ipaddr":"10.22.2.1","netmask":"255.255.255.0"}
        }]}),
    );
    let peer = Peer::start(vec![
        networks.clone(),
        interfaces.clone(),
        networks,
        interfaces,
        get(path, json!({"result":"malformed"})),
    ])
    .await;
    let c = &peer.client;
    let findings = parsed(&docker::network_check(c).await);
    assert_eq!(findings.as_array().unwrap().len(), 2);
    let message = docker::with_network_warnings(c, "APP", "done".into()).await;
    assert!(
        message.starts_with("done\nwarning: Docker network 'app_default'"),
        "{message}"
    );
    assert!(!message.contains("apple_default"));
    assert_eq!(
        docker::with_network_warnings(c, "APP", "done".into()).await,
        "done"
    );
    peer.finish().await;
}
