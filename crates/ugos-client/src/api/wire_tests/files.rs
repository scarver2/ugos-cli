use super::*;
use crate::api::files::FilesApi;
use std::{fs, path::PathBuf, sync::Mutex};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!("ugos-wire-{}", hex::encode(nonce)));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn encrypted_post(mock: &Mock, path: &str, expected: &Value) {
    let hit = one(mock, "POST", path);
    assert_eq!(
        hit.body["req_body_sha256"],
        crate::crypto::sha256_hex(&expected.to_string())
    );
    assert!(
        hit.body["encrypt_req_body"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(hit.body.as_object().unwrap().len(), 2);
    assert!(!hit.body.to_string().contains("fixture-private"));
    assert!(!hit.headers.contains("fixture-private"));
    let query = params(&hit);
    assert_eq!(query.len(), 1);
    assert_eq!(query[0].0, "encrypt_query");
    assert_ne!(query[0].1, "");
}

#[tokio::test]
async fn directory_listing_selects_right_pane_and_requests_recycle_entries() {
    let _guard = lock().await;
    let path = "v2/filemgr/getDirFileListV2";
    let listing = json!({
        "left_files": {"files": [{"name": "ignored"}]},
        "right_files": {"files": [
            {"name": "docs", "file_type": 1},
            {"name": "a.txt", "size": 123}
        ]}
    });
    let volumes = json!({"result": [{"path": "/vol1", "free": 9_876_543_210_i64}]});
    let (mock, c) = connect(vec![
        reply(path, listing),
        reply("filemgr/getVolumes", volumes),
    ])
    .await;
    let entries = c.fs_list("/fixture-private").await.unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name, "docs");
    assert!(entries[0].is_dir());
    assert_eq!(entries[1].size, 123);
    encrypted_post(
        &mock,
        path,
        &json!({"path":"/fixture-private","page":1,"limit":1000,"is_shield_recycle":false}),
    );
    let volumes = c.fs_volumes().await.unwrap();
    assert_eq!(volumes[0].free, 9_876_543_210);
    get(&mock, "filemgr/getVolumes", &[]);
}

#[tokio::test]
async fn null_directory_is_empty_but_a_rejected_listing_is_an_error() {
    let _guard = lock().await;
    let path = "v2/filemgr/getDirFileListV2";
    let (_mock, c) = connect(vec![reply(path, json!({"right_files":{"files":null}}))]).await;
    assert!(c.fs_list("/empty").await.unwrap().is_empty());
    let (mock, c) = connect(vec![rejected(path)]).await;
    assert!(matches!(
        c.fs_list("/denied").await,
        Err(UgosError::Api { code: 4999, .. })
    ));
    let _ = one(&mock, "POST", path);
}

#[tokio::test]
async fn encrypted_mutations_bind_path_new_name_and_removal_mode() {
    let _guard = lock().await;
    for forever in [true, false] {
        let (mock, c) = connect(vec![]).await;
        let path = "/fixture-private/old";
        let paths = [
            "/fixture-private/new".into(),
            "/fixture-private/other".into(),
        ];
        c.fs_mkdir(path).await.unwrap();
        c.fs_rename(path, "new").await.unwrap();
        c.fs_remove(&paths, forever).await.unwrap();
        encrypted_post(&mock, "v2/filemgr/createFolder", &json!({"path":path}));
        encrypted_post(
            &mock,
            "v2/filemgr/rename",
            &json!({"path":path,"new_name":"new"}),
        );
        encrypted_post(
            &mock,
            "v2/filemgr/delPaths",
            &json!({"paths":paths,"forever":forever}),
        );
    }
}

#[tokio::test]
async fn download_replaces_destination_only_after_progress_and_flush() {
    let _guard = lock().await;
    let path = "filemgr/downloadFile";
    // The loopback fixture serves JSON files. A successful envelope is still file content.
    let data = json!({"sample":"file bytes"});
    let (mock, c) = connect(vec![reply(path, data.clone())]).await;
    let scratch = Scratch::new();
    let local = scratch.0.join("data.json");
    let partial = scratch.0.join("data.json.part");
    fs::write(&local, b"original").unwrap();
    let progress = Mutex::new(Vec::new());
    let remote = "/test/a+b & c.json";
    let size = c
        .fs_download(remote, &local, &|written| {
            assert_eq!(fs::read(&local).unwrap(), b"original");
            assert!(partial.is_file());
            progress.lock().unwrap().push(written);
        })
        .await
        .unwrap();
    let contents = fs::read(&local).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&contents).unwrap(),
        json!({"code":200,"msg":"scripted","data":data})
    );
    assert_eq!(size, contents.len() as u64);
    assert_eq!(progress.into_inner().unwrap().last(), Some(&size));
    assert!(!partial.exists());
    get(&mock, path, &[("paths", remote)]);
}

#[tokio::test]
async fn rejected_download_preserves_previous_file_without_progress() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![rejected("filemgr/downloadFile")]).await;
    let scratch = Scratch::new();
    let local = scratch.0.join("keep");
    fs::write(&local, b"prior").unwrap();
    let err = c
        .fs_download("/denied", &local, &|_| unreachable!())
        .await
        .unwrap_err();
    assert!(matches!(err, UgosError::Api { code: 4999, .. }));
    assert_eq!(fs::read(&local).unwrap(), b"prior");
    assert!(!scratch.0.join("keep.part").exists());
    let _ = one(&mock, "GET", "filemgr/downloadFile");
}

#[tokio::test]
async fn upload_announces_then_sends_bytes_and_uses_server_placement() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![reply(
        "filemgr/fileUploadV2",
        json!({"result":"/renamed.json"}),
    )])
    .await;
    let scratch = Scratch::new();
    let local = scratch.0.join("test.json");
    let bytes = br#"{"sample":42}"#;
    fs::write(&local, bytes).unwrap();
    let size = bytes.len() as u64;
    let progress = Mutex::new(Vec::new());
    let placed = c
        .fs_upload_with_progress(&local, "/a b+", &|done, total| {
            progress.lock().unwrap().push((done, total));
        })
        .await
        .unwrap();
    assert_eq!(placed, "/renamed.json");
    assert_eq!(progress.into_inner().unwrap(), [(size, size)]);
    let transfers: Vec<_> = mock
        .all()
        .into_iter()
        .filter(|hit| hit.path.contains("/filemgr/"))
        .map(|hit| hit.path)
        .collect();
    assert_eq!(transfers.len(), 2);
    assert!(transfers[0].ends_with("/fileUpload"));
    assert!(transfers[1].ends_with("/fileUploadV2"));
    let announce = one(&mock, "POST", "filemgr/fileUpload");
    assert!(announce.headers.contains("multipart/form-data"));
    let piece = one(&mock, "POST", "filemgr/fileUploadV2");
    assert_eq!(piece.body, json!({"sample":42}));
    assert!(piece.headers.contains("application/octet-stream"));
    let header = piece
        .headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("ug-param"))
        .unwrap()
        .1;
    let meta: Value = serde_json::from_str(header).unwrap();
    assert_eq!(meta["dir"], "%2Fa%20b%2B");
    assert_eq!(meta["file_name"], "test.json");
    assert_eq!(meta["begin_size"], 0);
    assert_eq!(meta["current_size"], size);
    assert_eq!(meta["size"], size);
    assert_eq!(meta["first_request"], false);
    assert_eq!(meta["resume"], true);
}

#[tokio::test]
async fn empty_upload_sends_one_piece_and_falls_back_to_requested_path() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![]).await;
    let scratch = Scratch::new();
    let local = scratch.0.join("empty");
    fs::write(&local, []).unwrap();
    let progress = Mutex::new(Vec::new());
    let placed = c
        .fs_upload_with_progress(&local, "/demo", &|done, total| {
            progress.lock().unwrap().push((done, total));
        })
        .await
        .unwrap();
    assert_eq!(placed, "/demo/empty");
    assert_eq!(progress.into_inner().unwrap(), [(0, 0)]);
    let _ = one(&mock, "POST", "filemgr/fileUploadV2");
}

#[tokio::test]
async fn upload_failure_stops_at_the_rejected_stage_without_progress() {
    let _guard = lock().await;
    let scratch = Scratch::new();
    let local = scratch.0.join("sample");
    fs::write(&local, b"abc").unwrap();
    for (path, reason, pieces) in [
        ("filemgr/fileUpload", "upload handshake rejected", 0),
        (
            "filemgr/fileUploadV2",
            "sending file contents failed at byte 0 of 3",
            1,
        ),
    ] {
        let (mock, c) = connect(vec![rejected(path)]).await;
        let err = c
            .fs_upload_with_progress(&local, "/demo", &|_, _| unreachable!())
            .await
            .unwrap_err();
        assert!(matches!(err, UgosError::OperationFailed(msg) if msg.starts_with(reason)));
        let _ = one(&mock, "POST", "filemgr/fileUpload");
        assert_eq!(mock.ending_with("/filemgr/fileUploadV2").len(), pieces);
    }
}

#[tokio::test]
async fn missing_source_does_not_begin_a_transfer() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![]).await;
    let scratch = Scratch::new();
    assert!(matches!(
        c.fs_upload(&scratch.0.join("absent"), "/demo").await,
        Err(UgosError::Io { .. })
    ));
    assert!(mock.ending_with("/filemgr/fileUpload").is_empty());
    assert!(mock.ending_with("/filemgr/fileUploadV2").is_empty());
}
