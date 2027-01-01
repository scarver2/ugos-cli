#![allow(clippy::unwrap_used)]
use super::*;
use crate::ops::logcenter::platform_fixture::fixture;
use crate::test_support::lock;

const FOLDER: &str = "/versionExplorer/folderInfo";
const LIST: &str = "/v2/versionExplorer/versionListInfo";
const HISTORY: &str = "/versionExplorer/getVersionAllList";
fn listing() -> Value {
    json!({"right_files":{"files":[{"path":"/live","inode":32},{"path":"/gone","inode":"004","uuid":"abc","file_type":1,"is_deleted":true}]}})
}

#[tokio::test]
async fn searches_all_scopes_then_refuses_missing_folder() {
    let _guard = lock().await;
    let (mock, c) = fixture([(FOLDER, 200, json!({"folders":null}))]).await;
    assert!(matches!(find(&c,"unknown").await,Err(UgosError::Refused(s)) if s.contains("unknown")));
    let hits = mock.ending_with(FOLDER);
    assert_eq!(hits.len(), 3);
    for (hit, kind) in hits.iter().zip(["share", "user", "domain"]) {
        assert!(
            hit.headers
                .contains(&format!("type={kind}&page=1&size=2048"))
        );
    }
}
#[tokio::test]
async fn retention_guards_and_readback() {
    let _guard = lock().await;
    let (mock, c) = fixture([(
        FOLDER,
        200,
        json!({"folders":[{"name":"a","path":"/a","enable":true,"save_number":8}]}),
    )])
    .await;
    for keep in [0, 33] {
        assert!(
            matches!(set_folder(&c,"a",&FolderChange{keep:Some(keep),..Default::default()},true).await,Err(UgosError::Refused(s)) if s.contains("32"))
        );
    }
    for change in [
        FolderChange {
            enable: Some(false),
            ..Default::default()
        },
        FolderChange {
            keep: Some(1),
            ..Default::default()
        },
    ] {
        assert!(matches!(
            set_folder(&c, "a", &change, false).await,
            Err(UgosError::NeedsForce(_))
        ));
    }
    assert!(mock.ending_with(FOLDER).iter().all(|h| h.method == "GET"));
    let change = FolderChange {
        rescan: true,
        ..Default::default()
    };
    assert_eq!(
        set_folder(&c, "a", &change, false)
            .await
            .unwrap()
            .save_number,
        8
    );
    assert_eq!(
        mock.ending_with(FOLDER)[5].body,
        json!({"name":"a","path":"/a","enable":true,"save_number":8,"rescan":true})
    );
    assert!(
        matches!(set_folder(&c,"/a",&FolderChange{keep:Some(1),..change},true).await,Err(UgosError::Refused(s)) if s.contains("did not change"))
    );
    let (mock, c) = fixture([(FOLDER, 200, json!({"folders":[{"name":"a","path":"/a"}]}))]).await;
    assert!(
        matches!(set_folder(&c,"a",&change,false).await,Err(UgosError::Refused(s)) if s.contains("rescanning"))
    );
    assert!(
        matches!(set_folder(&c,"a",&FolderChange{enable:Some(true),..Default::default()},false).await,Err(UgosError::Refused(s)) if s.contains("did not change"))
    );
    assert_eq!(mock.ending_with(FOLDER)[2].body["save_number"], 5);
}
#[test]
fn only_known_folder_errors_are_translated() {
    let api = |code| UgosError::Api {
        code,
        msg: "pending".into(),
    };
    for (code, why) in [
        (5009, "space"),
        (50000, "find"),
        (50001, "pending"),
        (50002, "cannot keep"),
        (50003, "migrates"),
    ] {
        assert!(matches!(change_error(api(code)),UgosError::Refused(s) if s.contains(why)));
    }
    assert!(matches!(
        change_error(api(42)),
        UgosError::Api { code: 42, .. }
    ));
}
#[tokio::test]
async fn calendar_bounds_and_progress_defaults() {
    let _guard = lock().await;
    let progress = "/versionExplorer/dataCompatibilityProgress";
    let (mock, c) = fixture([
        (progress, 200, json!({"result":71})),
        (
            "/versionExplorer/getMonthVersion",
            200,
            json!({"day":[{"modify":true}]}),
        ),
    ])
    .await;
    for m in [0, 13] {
        assert!(matches!(
            calendar(&c, 2025, m, 123).await,
            Err(UgosError::Refused(_))
        ));
    }
    assert!(calendar(&c, 2025, 12, 123).await.unwrap().day[0].modify);
    assert!(
        mock.ending_with("getMonthVersion")[0]
            .headers
            .contains("year=2025&month=12&current_time=123")
    );
    assert_eq!(migration_progress(&c).await.unwrap(), 71);
    let (_mock, c) = fixture([]).await;
    assert_eq!(migration_progress(&c).await.unwrap(), 0);
}
#[tokio::test]
async fn list_and_history_shapes_and_inode_encoding() {
    let _guard = lock().await;
    let (_mock, c) = fixture([]).await;
    assert_eq!(
        list(&c, "/", 1, false).await.unwrap(),
        Vec::<VersionItem>::new()
    );
    let (_mock, c) = fixture([(LIST, 200, json!({"right_files":{"files":false}}))]).await;
    assert!(matches!(
        list(&c, "/", 1, false).await,
        Err(UgosError::Json(_))
    ));
    let (mock, c) = fixture([
        (LIST, 200, listing()),
        (HISTORY, 200, json!({"result":null})),
    ])
    .await;
    for path in ["/gone/", "/live"] {
        assert_eq!(
            history(&c, path, 1).await.unwrap(),
            Vec::<FileVersion>::new()
        );
    }
    let hits = mock.ending_with(HISTORY);
    assert!(hits[0].headers.contains("inode=004&uuid=abc"));
    assert!(hits[1].headers.contains("inode=32"));
    assert!(
        matches!(history(&c,"/missing",1).await,Err(UgosError::Refused(s)) if s.contains("missing"))
    );
}
#[tokio::test]
async fn deleted_operations_validate_whole_batch_before_mutation() {
    let _guard = lock().await;
    let (mock, c) = fixture([(LIST, 200, listing())]).await;
    let paths = ["/gone".into(), "/live".into()];
    assert!(
        matches!(restore_deleted(&c,&[],1).await,Err(UgosError::Refused(s)) if s.contains("at least"))
    );
    assert!(
        matches!(restore_deleted(&c,&paths,1).await,Err(UgosError::Refused(s)) if s.contains("not deleted"))
    );
    assert!(matches!(
        clear_deleted(&c, &paths[..1], false, 1).await,
        Err(UgosError::NeedsForce(_))
    ));
    restore_deleted(&c, &paths[..1], 1).await.unwrap();
    clear_deleted(&c, &paths[..1], true, 1).await.unwrap();
    for path in ["restoreDelDir", "clearDelDirVersion"] {
        let hits = mock.ending_with(path);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].body,
            json!([{"path":"/gone","inode":"004","uuid":"abc","is_dir":true}])
        );
    }
}
#[tokio::test]
async fn copy_requires_version_destination_and_overwrite_consent() {
    let _guard = lock().await;
    let versions = json!({"result":[{"path":"/gone","version_number":"v1","version_timestamp":42,"file_type":1}]});
    let (mock, c) = fixture([
        (LIST, 200, listing()),
        (HISTORY, 200, versions.clone()),
        ("filemgr/determinePath", 200, json!({"result":"bad"})),
    ])
    .await;
    assert!(matches!(
        copy_version(&c, "/gone", "v1", "/d", Clash::Overwrite, false, 1).await,
        Err(UgosError::NeedsForce(_))
    ));
    assert!(mock.ending_with(LIST).is_empty());
    assert!(
        matches!(copy_version(&c,"/gone","v2","/d",Clash::Skip,false,1).await,Err(UgosError::Refused(s)) if s.contains("v2"))
    );
    assert!(
        matches!(copy_version(&c,"/gone","v1","/d",Clash::Skip,false,1).await,Err(UgosError::Refused(s)) if s.contains("/d"))
    );
    assert!(mock.ending_with("copyVersionToNAS").is_empty());
    let (mock, c) = fixture([
        (LIST, 200, listing()),
        (HISTORY, 200, versions),
        ("filemgr/determinePath", 200, json!({"result":""})),
    ])
    .await;
    for clash in [Clash::Skip, Clash::Overwrite, Clash::KeepBoth] {
        copy_version(&c, "/gone", "v1", "/d", clash, true, 1)
            .await
            .unwrap();
    }
    let hits = mock.ending_with("copyVersionToNAS");
    assert_eq!(hits.len(), 3);
    for (hit, operation) in hits.iter().zip([0, 1, 3]) {
        let expected = json!({"paths":[{"path":"/gone","file_type":1,"version_number":"v1"}],"dst":"/d","deadline_timestamp":"42","operation_type":operation,"contain_delete":true});
        assert!(hit.body["encrypt_req_body"].is_string());
        assert_eq!(
            hit.body["req_body_sha256"],
            crate::crypto::sha256_hex(&expected.to_string())
        );
    }
}
