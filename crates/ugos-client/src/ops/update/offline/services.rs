use crate::client::loopback::{Scratch, Test, field, file, get, post, setup, upload};
use crate::error::UgosError::{Api, NeedsForce, Refused};
use crate::ops::update::{about, backup, index};
use serde_json::json;
use std::fs;

const SET: &str = "api/ugreen.thumb/setThumbStatus";
const STATUS: &str = "api/ugreen.thumb/getThumbStatus";
const SERVICES: &str = "v1/backup_restore/services/list";
const USER: &str = "v1/user/current/user";

#[tokio::test]
async fn about_keeps_unknown_fields_and_defaults_invalid_warranty_dates() -> Test {
    let machine = json!({"model":"fixture","extra":[42]});
    let repair = "v1/sysinfo/machine/repair/status";
    let (c, s) = setup(vec![
        get("v1/sysinfo/machine/common", machine.clone()),
        get(
            repair,
            json!({"repairStartTime":1_700_000_000_000_i64,"repairEndTime":1_800_000_000_000_i64}),
        ),
        get(repair, json!({"repairStartTime":"invalid"})),
        get(
            "v1/sysinfo/collect/getInfo",
            json!({"result":[{"name":"fixture","type":2,"ports":"80,443","udpPorts":"53"}]}),
        ),
    ])
    .await?;
    assert_eq!(about::machine(&c).await?, machine);
    assert_eq!(
        about::repair(&c).await?,
        (1_700_000_000_000, 1_800_000_000_000)
    );
    assert_eq!(about::repair(&c).await?, (0, 0));
    let ports = about::ports(&c).await?;
    assert_eq!(ports.len(), 1);
    assert_eq!(
        (
            ports[0].kind,
            ports[0].ports.as_str(),
            ports[0].udp_ports.as_str()
        ),
        (2, "80,443", "53")
    );
    s.finish().await
}

#[tokio::test]
async fn invalid_pause_empty_selection_and_unconfirmed_resets_make_no_requests() -> Test {
    let (c, s) = setup(vec![]).await?;
    for hours in [-1, 0, 3, 4, 6, i64::MAX] {
        assert!(matches!(index::pause(&c, hours).await, Err(Refused(_))));
    }
    assert!(matches!(
        index::regenerate(&c, false, true, &[]).await,
        Err(Refused(_))
    ));
    assert!(matches!(
        backup::reset_network(&c, false).await,
        Err(NeedsForce(_))
    ));
    assert!(matches!(
        backup::reset_factory(&c, false).await,
        Err(NeedsForce(_))
    ));
    s.finish().await
}

#[tokio::test]
async fn pause_distinguishes_empty_queue_other_failures_and_unchanged_state() -> Test {
    let pause = || post(SET, json!({"target_status":3,"count_down_time":3600}));
    let (c, s) = setup(vec![
        pause().fail(1109),
        pause().fail(777),
        pause(),
        get(STATUS, json!({"status":1})),
    ])
    .await?;
    assert!(matches!(index::pause(&c,1).await, Err(Refused(m)) if m.contains("nothing to pause")));
    assert!(matches!(
        index::pause(&c, 1).await,
        Err(Api { code: 777, .. })
    ));
    assert!(matches!(index::pause(&c,1).await, Err(Refused(m)) if m.contains("not paused")));
    s.finish().await
}

#[tokio::test]
async fn pause_and_resume_read_back_status() -> Test {
    for hours in [1, 2, 5] {
        let seconds = hours * 3600;
        let (c, s) = setup(vec![
            post(SET, json!({"target_status":3,"count_down_time":seconds})),
            get(STATUS, json!({"status":3,"count_down_time":seconds})),
            post(SET, json!({"target_status":1})),
            get(STATUS, json!({"status":1,"progress":23})),
        ])
        .await?;
        assert_eq!(index::pause(&c, hours).await?.count_down_time, seconds);
        assert_eq!(index::resume(&c).await?.progress, 23);
        s.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn ranges_accept_null_and_regeneration_sends_exact_scope() -> Test {
    let ranges = "api/ugreen.thumb/getPregenList?app_id=com.ugreen.ctlmgr";
    let regen = "api/ugreen.thumb/regenerate";
    let (c,s)=setup(vec![
        get(ranges,json!({"list":null})),
        get(ranges,json!({"list":[{"id":7,"dirs":["/fixture"]}]})),
        post(regen,json!({"app_id":"com.ugreen.ctlmgr","regen_all":false,"only_for_missing":true,"ids":[7]})),
        get(STATUS,json!({"status":5})),
        post(regen,json!({"app_id":"com.ugreen.ctlmgr","regen_all":true,"only_for_missing":false,"ids":[]})),
        get(STATUS,json!({"status":1}))
    ]).await?;
    assert_eq!(index::ranges(&c).await?.list.len(), 0);
    let list = index::ranges(&c).await?.list;
    assert_eq!(list[0].dirs, ["/fixture"]);
    assert_eq!(
        index::regenerate(&c, false, true, &[list[0].id])
            .await?
            .status,
        5
    );
    assert_eq!(index::regenerate(&c, true, false, &[]).await?.status, 1);
    s.finish().await
}

#[tokio::test]
async fn backup_metadata_and_progress_recognize_only_queue_empty_as_none() -> Test {
    let status = "v1/backup_restore/status";
    let restore = "v1/backup_restore/progress?type=1";
    let (c, s) = setup(vec![
        get(status, json!({"result":1})),
        get(status, json!({})),
        get(
            "v1/backup_restore/backup/info?enable=0",
            json!({"serverName":"fixture","lastBackupTime":19,"systemVersion":"v2"}),
        ),
        get("v1/backup_restore/progress?type=0", json!({})).fail(1109),
        get(
            restore,
            json!({"status":"proccessing","total":7,"completed":3}),
        ),
        get(restore, json!({})).fail(777),
    ])
    .await?;
    assert!(backup::cloud_scheduled(&c).await?);
    assert!(!backup::cloud_scheduled(&c).await?);
    let info = backup::cloud_info(&c).await?;
    assert_eq!(
        (
            info.server_name.as_str(),
            info.last_backup_time,
            info.system_version.as_str()
        ),
        ("fixture", 19, "v2")
    );
    assert!(backup::progress(&c, false).await?.is_none());
    let task = backup::progress(&c, true).await?.ok_or("missing task")?;
    assert_eq!(
        (task.status.as_str(), task.total, task.completed),
        ("proccessing", 7, 3)
    );
    assert!(matches!(
        backup::progress(&c, true).await,
        Err(Api { code: 777, .. })
    ));
    s.finish().await
}

#[tokio::test]
async fn save_preserves_destination_on_empty_or_error_download() -> Test {
    let dir = Scratch::new()?;
    let dest = dir.0.join("backup_restore.ugb");
    let download = || {
        get(
            "v1/backup_restore/backupnow?uid=42&backup_local=1",
            json!({}),
        )
    };
    let user = || get(USER, json!({"uid":42}));
    let (c, s) = setup(vec![
        user(),
        download().bytes(vec![0, 255]),
        user(),
        download().bytes(vec![]),
        user(),
        download().fail(777),
    ])
    .await?;
    assert!(matches!(
        backup::save_local(&c, &dest.with_extension("zip")).await,
        Err(Refused(_))
    ));
    assert_eq!(backup::save_local(&c, &dest).await?, 2);
    assert!(matches!(
        backup::save_local(&c, &dest).await,
        Err(Refused(_))
    ));
    assert!(matches!(
        backup::save_local(&c, &dest).await,
        Err(Api { code: 777, .. })
    ));
    assert_eq!(fs::read(dest)?, [0, 255]);
    s.finish().await
}

#[tokio::test]
async fn restore_checks_selection_consent_and_import_before_sorted_deduplicated_post() -> Test {
    let dir = Scratch::new()?;
    let dest = dir.0.join("backup_restore.ugb");
    fs::write(&dest, b"fixture")?;
    let tree = || {
        get(
            SERVICES,
            json!({"invalid":null,"group":{"item":[null,{"service_name":"z"},{"service_name":"a"},{"service_name":"z"}]}}),
        )
    };
    let selected = ["GROUP/ITEM".into()];
    let (c, s) = setup(vec![tree(), tree()]).await?;
    assert!(matches!(
        backup::restore(&c, &dest, &["unknown".into()], true).await,
        Err(Refused(_))
    ));
    assert!(matches!(
        backup::restore(&c, &dest, &selected, false).await,
        Err(NeedsForce(_))
    ));
    s.finish().await?;
    for timestamp in [0, 123] {
        let mut steps = vec![
            tree(),
            get(USER, json!({"uid":42})),
            upload(
                "v1/backup_restore/import",
                vec![
                    field("uid", "42"),
                    field("is_local", "1"),
                    file("backup_restore.ugb", b"fixture".to_vec()),
                ],
            ),
            get(
                "v1/backup_restore/backup/info/local",
                json!({"lastBackupTime":timestamp}),
            ),
        ];
        if timestamp != 0 {
            steps.push(post(
                "v1/backup_restore/restore",
                json!({"services":["a","z"],"is_local":true}),
            ));
        }
        let (c, s) = setup(steps).await?;
        let result = backup::restore(&c, &dest, &selected, true).await;
        if timestamp == 0 {
            assert!(matches!(result, Err(Refused(m)) if m.contains("no configuration")));
        } else {
            assert_eq!(result?, json!({}));
        }
        s.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn network_reply_keeps_only_string_addresses() -> Test {
    let (c, s) = setup(vec![get(
        "v1/backup_restore/network/reset",
        json!({"result":[null,{"ipaddr":1},{"ipaddr":"127.0.0.1"},{"ipaddr":"::1"}]}),
    )])
    .await?;
    assert_eq!(backup::reset_network(&c, true).await?, ["127.0.0.1", "::1"]);
    s.finish().await
}
