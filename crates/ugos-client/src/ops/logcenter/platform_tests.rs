#![allow(clippy::unwrap_used)]
use super::*;
use crate::ops::logcenter::platform_fixture::fixture;
use crate::test_support::lock;

#[test]
fn archive_filters_are_validated_before_writing() {
    for (change, why) in [
        (
            ArchiveChange {
                data_mb: Some(501),
                ..Default::default()
            },
            "size",
        ),
        (
            ArchiveChange {
                entries: Some(-1),
                ..Default::default()
            },
            "entry",
        ),
        (
            ArchiveChange {
                months: Some(1),
                ..Default::default()
            },
            "months",
        ),
        (
            ArchiveChange {
                status: Some(true),
                ..Default::default()
            },
            "folder",
        ),
        (
            ArchiveChange {
                status: Some(true),
                path: Some("/a".into()),
                ..Default::default()
            },
            "trigger",
        ),
    ] {
        assert!(
            matches!(archive_next(ArchiveConfig::default(),&change),Err(UgosError::Refused(s)) if s.contains(why))
        );
    }
    let next = archive_next(
        ArchiveConfig::default(),
        &ArchiveChange {
            status: Some(true),
            data_mb: Some(1024),
            entries: Some(5_000_000),
            months: Some(12),
            path: Some("/a".into()),
        },
    )
    .unwrap();
    assert_eq!(
        (next.data_bytes, next.num, next.remain_time),
        (1024, 5_000_000, 12)
    );
}

#[tokio::test]
async fn archive_confirmation_and_readback() {
    let _guard = lock().await;
    let path = "/log/archive/config";
    let policy = json!({"status":true,"data_bytes":500,"path":"/a","num":0,"remain_time":0});
    let (mock, c) = fixture([(path, 200, policy.clone())]).await;
    assert!(matches!(
        set_archive(&c, &ArchiveChange::default(), false).await,
        Err(UgosError::NeedsForce(_))
    ));
    assert_eq!(mock.ending_with(path).len(), 1);
    assert!(
        set_archive(&c, &ArchiveChange::default(), true)
            .await
            .unwrap()
            .status
    );
    let hits = mock.ending_with(path);
    assert_eq!(hits[2].method, "POST");
    assert_eq!(hits[2].body, policy);
    for change in [
        ArchiveChange {
            months: Some(3),
            ..Default::default()
        },
        ArchiveChange {
            status: Some(false),
            ..Default::default()
        },
        ArchiveChange {
            path: Some("/b".into()),
            ..Default::default()
        },
    ] {
        assert!(
            matches!(set_archive(&c,&change,true).await,Err(UgosError::Refused(s)) if s.contains("did not change"))
        );
    }
}

#[tokio::test]
async fn notification_filter_validation_and_roundtrip() {
    let _guard = lock().await;
    let path = "/log/notify/config";
    let (mock, c) = fixture([(path, 200, json!({"levels":null}))]).await;
    for (change, why) in [
        (
            NotifyChange {
                status: Some(true),
                ..Default::default()
            },
            "filter",
        ),
        (
            NotifyChange {
                levels: Some(vec!["debug".into()]),
                ..Default::default()
            },
            "level",
        ),
        (
            NotifyChange {
                modules: Some(vec!["samba".into()]),
                ..Default::default()
            },
            "module",
        ),
    ] {
        assert!(
            matches!(set_notify(&c,&change).await,Err(UgosError::Refused(s)) if s.contains(why))
        );
    }
    assert!(mock.ending_with(path).iter().all(|h| h.method == "GET"));
    let change = NotifyChange {
        status: Some(true),
        keyword: Some("disk".into()),
        levels: Some(vec!["critical".into()]),
        modules: Some(vec!["login".into()]),
        operators: Some(vec!["tester".into()]),
    };
    assert!(
        matches!(set_notify(&c,&change).await,Err(UgosError::Refused(s)) if s.contains("did not change"))
    );
    let body = json!({"status":true,"keywords":["disk"],"levels":["critical"],"modules":["login"],"operators":["tester"]});
    assert_eq!(mock.ending_with(path)[4].body, body);
    let (_mock, c) = fixture([(path, 200, body)]).await;
    assert_eq!(set_notify(&c, &change).await.unwrap().keywords, ["disk"]);
}

#[tokio::test]
async fn records_and_file_manager() {
    let _guard = lock().await;
    let (mock, c) = fixture([
        (
            "/log/usersandmodules",
            200,
            json!({"users":null,"modules":["other"]}),
        ),
        ("/log/filemgr/config", 200, json!({"status":true})),
        (
            "/log/archive/record",
            200,
            json!({"list":[{"output_path":"/a"}]}),
        ),
        ("/log/notify/record", 200, json!({"list":null})),
    ])
    .await;
    for transfer in [true, false] {
        assert_eq!(
            users_and_modules(&c, transfer).await.unwrap().modules,
            ["other"]
        );
    }
    let hits = mock.ending_with("usersandmodules");
    assert!(hits[0].headers.contains("log_type=1"));
    assert!(hits[1].headers.contains("log_type=0"));
    assert!(set_filemgr(&c, true).await.unwrap());
    assert!(matches!(
        set_filemgr(&c, false).await,
        Err(UgosError::Refused(_))
    ));
    assert_eq!(
        mock.ending_with("filemgr/config")[2].body,
        json!({"status":false})
    );
    assert_eq!(
        archive_records(&c, 3).await.unwrap().list[0].output_path,
        "/a"
    );
    assert_eq!(
        notify_records(&c, 2).await.unwrap().list,
        Vec::<NotifyRecord>::new()
    );
    assert!(
        mock.ending_with("archive/record")[0]
            .headers
            .contains("page=3&size=20")
    );
}

#[tokio::test]
async fn viewer_shapes_and_mutations() {
    let _guard = lock().await;
    let path = "/log/archive/visualizer/files";
    for data in [json!({}), json!({"result":null})] {
        let (_mock, c) = fixture([(path, 200, data)]).await;
        assert_eq!(viewer_files(&c).await.unwrap(), Vec::<ArchiveFile>::new());
    }
    let (mock, c) = fixture([(path, 200, json!({"result":false}))]).await;
    assert!(matches!(viewer_files(&c).await, Err(UgosError::Json(_))));
    assert!(
        matches!(add_viewer_file(&c,"a.ulog.zip").await,Err(UgosError::Refused(s)) if s.contains(".ulog"))
    );
    assert!(
        matches!(add_viewer_file(&c,"a.ulog").await,Err(UgosError::Refused(s)) if s.contains("did not take"))
    );
    assert_eq!(mock.ending_with(path)[1].body, json!({"files":["a.ulog"]}));
    let (mock, c) = fixture([(path, 200, json!({"result":[{"archive_id":9}]}))]).await;
    assert_eq!(viewer_files(&c).await.unwrap()[0].archive_id, 9);
    add_viewer_file(&c, "a.ulog").await.unwrap();
    open_viewer_file(&c, 9).await.unwrap();
    remove_viewer_file(&c, 9).await.unwrap();
    assert!(
        mock.ending_with("visualizer/open")[0]
            .headers
            .contains("archive_id=9")
    );
    assert_eq!(mock.ending_with(path)[2].method, "DELETE");
}

#[tokio::test]
async fn clearing_requires_force_and_distinguishes_transfer_logs() {
    let _guard = lock().await;
    let (mock, c) = fixture([]).await;
    assert!(matches!(
        clear(&c, false, Clear::All, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    clear(&c, false, Clear::All, true).await.unwrap();
    clear(&c, true, Clear::Before(42), true).await.unwrap();
    let hits = mock.ending_with("log/delete");
    assert_eq!(hits.len(), 2);
    assert!(hits[0].headers.contains("log_type="));
    assert!(!hits[0].headers.contains("to_time"));
    assert!(hits[1].headers.contains("log_type=1&to_time=42"));
}
#[tokio::test]
async fn export_preserves_response_bytes_and_reports_write_errors() {
    let _guard = lock().await;
    let (mock, c) = fixture([("log/export", 200, json!({"rows":42}))]).await;
    let dir = std::env::temp_dir().join(format!("ugos-export-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let dest = dir.join("out");
    let size = export(&c, &Export::default(), &dest).await.unwrap();
    let bytes = std::fs::read(&dest).unwrap();
    std::fs::remove_file(&dest).unwrap();
    let html = Export {
        html: true,
        transfer: true,
        from: Some(10),
        to: Some(20),
    };
    let result = export(&c, &html, &dir).await;
    std::fs::remove_dir(&dir).unwrap();
    assert!(matches!(result,Err(UgosError::Io{context,..}) if context.contains("writing")));
    assert_eq!(size, bytes.len() as u64);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["data"]["rows"],
        42
    );
    let hits = mock.ending_with("log/export");
    assert!(hits[0].headers.contains("export_type=csv"));
    assert!(!hits[0].headers.contains("from_time"));
    assert!(
        hits[1]
            .headers
            .contains("export_type=html&lang=en-US&log_type=1&from_time=10&to_time=20")
    );
}
