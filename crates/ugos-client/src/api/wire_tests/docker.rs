use super::*;
use crate::api::docker::DockerApi;

#[tokio::test]
async fn compose_inventory_distinguishes_empty_from_unproven_absence() {
    let _guard = lock().await;
    let path = "docker/compose/GetProjectListV3";
    for data in [
        json!({"originalTotal":0}),
        json!({"originalTotal":0,"list":null}),
        json!({"list":[]}),
    ] {
        let (mock, c) = connect(vec![reply(path, data)]).await;
        assert!(c.project_list().await.unwrap().is_empty());
        assert!(c.complete_project_list().await.is_err());
        assert_eq!(mock.ending_with(path).len(), 2);
    }
    for data in [
        json!({"originalTotal":2,"list":[{"name":"only"}]}),
        json!({"originalTotal":1,"list":[{"name":" \t"}]}),
        json!({"originalTotal":-1,"list":[]}),
    ] {
        let (_mock, c) = connect(vec![reply(path, data)]).await;
        assert!(
            matches!(c.complete_project_list().await, Err(UgosError::OperationFailed(reason)) if reason == "incomplete project listing")
        );
    }
    let (mock, c) = connect(vec![reply(
        path,
        json!({"originalTotal":1,"list":[{"name":"dev","containerSum":3}]}),
    )])
    .await;
    let projects = c.complete_project_list().await.unwrap();
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].name, "dev");
    assert_eq!(projects[0].container_sum, 3);
    post(
        &mock,
        path,
        &json!({"projectName":"",
            "projectFilter":{
                "projectStatusFilter":[],"projectTypeFilter":[],"projectHasUpFilter":[]
            },
            "projectSort":{"projectSortEnum":1,"projectSortOrder":0}
        }),
    );
}

#[tokio::test]
async fn a_complete_container_listing_adds_up_to_the_reported_total() {
    let _guard = lock().await;
    let path = "docker/container/ContainerListV2";
    let rows = json!([{"containerId":"a","imageId":"sha256:1"},{"containerId":"b"}]);
    let (mock, c) = connect(vec![reply(path, json!({"originalTotal":2,"result":rows}))]).await;
    let all = c.complete_container_list().await.unwrap();
    assert_eq!(all[0].image_id, "sha256:1");
    assert_eq!(all[1].image_id, "");
    post(&mock, path, &json!({"pageNum":1,"pageSize":100}));
    // The second page repeats the first, so the total is never made up.
    for data in [
        json!({"originalTotal":4,"result":rows}),
        json!({"originalTotal":1,"result":rows}),
        json!({"originalTotal":1,"result":null}),
    ] {
        let (_mock, c) = connect(vec![reply(path, data)]).await;
        assert!(c.complete_container_list().await.is_err());
    }
}

#[tokio::test]
async fn compose_create_update_and_down_keep_distinct_flags() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![]).await;
    let yaml = "services:\n  demo:\n    image: stub:2\n";
    c.project_create("demo", "/demo", yaml, false)
        .await
        .unwrap();
    c.project_update("demo", yaml, true).await.unwrap();
    c.project_remove("demo", false).await.unwrap();
    post(
        &mock,
        "docker/compose/CreateProject",
        &json!({"projectName":"demo","projectPath":"/demo","projectContent":yaml,
            "runProject":false,"cols":60,"latestImages":false}),
    );
    post(
        &mock,
        "docker/compose/UpdateProject",
        &json!({"projectName":"demo","projectContent":yaml,
            "runProject":true,"cols":60,"latestImages":true}),
    );
    post(
        &mock,
        "docker/compose/DownProject",
        &json!({"projectName":"demo","delImages":false}),
    );
}

#[tokio::test]
async fn compose_lookups_use_name_or_project_name_and_unwrap_results() {
    let _guard = lock().await;
    let name = "app & tools+β";
    let (mock, c) = connect(vec![
        reply("docker/compose/CheckProjectName", json!({"result":false})),
        reply(
            "docker/compose/GetProjectInfoV2",
            json!({"name":name,"path":"/stack"}),
        ),
        reply("docker/compose/ShowOfflineContainers", json!([{"id":3}])),
        reply(
            "docker/compose/GetDockerSharedFolder",
            json!({"result":"/share"}),
        ),
    ])
    .await;
    assert!(!c.project_check_name(name).await.unwrap());
    assert_eq!(c.project_show(name).await.unwrap().path, "/stack");
    assert_eq!(c.compose_containers(name).await.unwrap(), json!([{"id":3}]));
    assert_eq!(c.project_shared_folder().await.unwrap(), "/share");
    get(&mock, "docker/compose/CheckProjectName", &[("name", name)]);
    get(
        &mock,
        "docker/compose/GetProjectInfoV2",
        &[("projectName", name)],
    );
    get(
        &mock,
        "docker/compose/ShowOfflineContainers",
        &[("projectName", name)],
    );
}

#[tokio::test]
async fn container_lifecycle_uses_get_except_for_structured_commands() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![rejected("docker/container/ContainerKill")]).await;
    let id = "id+1&other=2";
    c.container_start(id).await.unwrap();
    c.container_restart(id).await.unwrap();
    c.container_stop(id).await.unwrap();
    assert!(matches!(
        c.container_kill(id).await,
        Err(UgosError::Api { code: 4999, .. })
    ));
    for action in [
        "StartContainer",
        "RestartContainer",
        "StopContainer",
        "ContainerKill",
    ] {
        get(
            &mock,
            &format!("docker/container/{action}"),
            &[("containerId", id)],
        );
    }
    c.container_clone(id, "copy").await.unwrap();
    c.container_batch(&[id.into(), "other".into()], "stop")
        .await
        .unwrap();
    c.container_remove(id).await.unwrap();
    post(
        &mock,
        "docker/container/CloneContainer",
        &json!({"containerId":id,"containerName":"copy"}),
    );
    post(
        &mock,
        "docker/container/BatchOperateContainer",
        &json!({"containerIds":[id,"other"],"operate":"stop"}),
    );
    post(
        &mock,
        "docker/container/RemoveContainer",
        &json!({"containerId":id}),
    );
}

#[tokio::test]
async fn local_pages_and_remote_search_preserve_paging_and_null_results() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![
        reply(
            "docker/container/ContainerListV2",
            json!({"originalTotal":17,"total":0,"result":null}),
        ),
        reply(
            "docker/image/ShowLocalImageV2",
            json!({"originalTotal":42,"result":[{"imageId":"local"}]}),
        ),
        reply(
            "docker/image/SearchImage",
            json!({"result":[{"imageName":"demo","imageVersion":"v1"}]}),
        ),
        reply("docker/view/GetEngineStatus", json!({"result":"running"})),
    ])
    .await;
    assert_eq!(c.docker_engine_status().await.unwrap(), "running");
    let containers = c.container_list(5, 4).await.unwrap();
    assert_eq!(containers.original_total, 17);
    assert!(containers.result.is_none());
    let images = c.docker_image_list(3, 20).await.unwrap();
    assert_eq!(images.original_total, 42);
    assert_eq!(images.result.unwrap()[0].image_id, "local");
    let found = c.docker_image_search("org/a+b", 2, 7).await.unwrap();
    assert_eq!(found[0].image_version, "v1");
    post(
        &mock,
        "docker/container/ContainerListV2",
        &json!({"pageNum":5,"pageSize":4}),
    );
    post(
        &mock,
        "docker/image/ShowLocalImageV2",
        &json!({"pageNum":3,"pageSize":20}),
    );
    get(
        &mock,
        "docker/image/SearchImage",
        &[("name", "org/a+b"), ("pageNum", "2"), ("pageSize", "7")],
    );
}

#[tokio::test]
async fn image_transfers_distinguish_url_path_name_and_id() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![]).await;
    let path = "/fixture/image archive.tar";
    let url = "http://127.0.0.1/image.tar";
    c.docker_image_download("demo", "v2").await.unwrap();
    c.docker_image_export("abc", path).await.unwrap();
    c.docker_image_load_path(path).await.unwrap();
    c.docker_image_load_url(url).await.unwrap();
    c.docker_image_delete("abc").await.unwrap();
    post(
        &mock,
        "docker/image/DownloadImage",
        &json!({"name":"demo","version":"v2"}),
    );
    post(
        &mock,
        "docker/image/ImageExport",
        &json!({"id":"abc","path":path}),
    );
    post(&mock, "docker/image/LoadPath", &json!({"path":path}));
    post(&mock, "docker/image/LoadUrl", &json!({"url":url}));
    post(&mock, "docker/image/DeleteImage", &json!({"id":"abc"}));
}
