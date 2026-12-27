use super::*;
use crate::api::storage::{StorageApi, pick_pool, pick_volume};

const DISKS: &str = "v2/storage/disk/list";
const POOLS: &str = "storage/pool/list";
const VOLUMES: &str = "storage/volume/list";
const ATTRIBUTE: &str = "storage/disk/attribute";
const SMART: &str = "storage/disk/smart/info";
const HISTORY: &str = "storage/disk/detection/list";
const PLANS: &str = "storage/disk/cron/list";

#[tokio::test]
async fn disk_lookup_uses_encrypted_inventory_and_exact_device_path() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![reply(
        DISKS,
        json!({"result": [
            {"name":"sda", "dev_name":"/dev/sda"},
            {"name":"sdb", "dev_name":"/dev/by-id/test", "temperature":37}
        ]}),
    )])
    .await;
    let disk = c.disk_find("  /dev/by-id/test ").await.unwrap();
    assert_eq!(disk.name, "sdb");
    assert_eq!(disk.temperature, 37);
    let hit = one(&mock, "GET", DISKS);
    let query = params(&hit);
    assert_eq!(query.len(), 1);
    assert_eq!(query[0].0, "encrypt_query");
    assert_ne!(query[0].1, "");
    assert!(!hit.headers.contains("by-id"));
}

#[tokio::test]
async fn absent_and_null_disk_lists_mean_no_match() {
    let _guard = lock().await;
    for data in [json!({}), json!({"result": null})] {
        let (mock, c) = connect(vec![reply(DISKS, data)]).await;
        assert!(
            matches!(c.disk_find(" sdz ").await, Err(UgosError::NotFound {kind:"disk",name}) if name == " sdz ")
        );
        let _ = one(&mock, "GET", DISKS);
    }
}

#[tokio::test]
async fn secondary_mount_resolves_to_its_pool_and_member_disk() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![
        reply(POOLS, json!({"result":[{"name":"old","disks":null},
            {"name":"pool2","disks":[{"dev_name":"/dev/sdb"}],"trim":{"scheduled":{"interval":7}}}]})),
        reply(VOLUMES, json!({"result":[{"name":"old","mntpaths":null},
            {"name":"vol2","poolname":"pool2","mntpaths":["/volume2","/archive"]}]})),
    ]).await;
    let volumes = c.volumes().await.unwrap();
    let pools = c.pools().await.unwrap();
    assert_eq!(volumes[0].mntpaths.len(), 0);
    assert_eq!(pools[0].disks.len(), 0);
    let volume = pick_volume(&volumes, "/archive///").unwrap();
    assert_eq!(volume.name, "vol2");
    let pool = pick_pool(&pools, &volume.poolname).unwrap();
    assert_eq!(pool.disks[0].dev_name, "/dev/sdb");
    assert_eq!(pool.trim.unwrap().scheduled.interval, 7);
    assert!(
        matches!(pick_volume(&volumes, "/archive/sub"), Err(UgosError::NotFound {kind:"volume", name}) if name == "/archive/sub")
    );
    assert!(
        matches!(pick_pool(&pools, "POOL2"), Err(UgosError::NotFound {kind:"pool", name}) if name == "POOL2")
    );
    get(&mock, POOLS, &[]);
    get(&mock, VOLUMES, &[]);
}

#[tokio::test]
async fn diagnostics_send_one_device_parameter_and_decode_distinct_reports() {
    let _guard = lock().await;
    let dev = "/dev/by-id/drive +&1";
    let (mock, c) = connect(vec![
        reply(
            ATTRIBUTE,
            json!({"serial_number":"fixture-2","size":8_000_000_000_000_i64}),
        ),
        reply(
            SMART,
            json!({"last":{"status":1},"report":[{"name":"temps","value":[33,35]}]}),
        ),
        reply(
            HISTORY,
            json!({"result":[{"type":2,"smart_type":1,"err_code":"E3"}]}),
        ),
        reply(
            PLANS,
            json!({"result":[{"disks":null},{"disks":[dev],"schedule":{"interval":4}}]}),
        ),
    ])
    .await;
    let attr = c.disk_attribute(dev).await.unwrap();
    assert_eq!(attr.serial_number, "fixture-2");
    assert_eq!(attr.size, 8_000_000_000_000);
    let smart = c.disk_smart(dev).await.unwrap();
    assert_eq!(smart.last.status, 1);
    assert_eq!(smart.report[0].value, json!([33, 35]));
    let history = c.disk_history(dev).await.unwrap();
    assert_eq!((history[0].r#type, history[0].smart_type), (2, 1));
    assert_eq!(history[0].err_code, "E3");
    let plans = c.disk_plans().await.unwrap();
    assert_eq!(plans[0].disks.len(), 0);
    assert_eq!(plans[1].disks, [dev]);
    assert_eq!(plans[1].schedule.interval, 4);
    for path in [ATTRIBUTE, SMART, HISTORY] {
        get(&mock, path, &[("disk", dev)]);
    }
    get(&mock, PLANS, &[]);
}

#[tokio::test]
async fn malformed_inventory_is_not_empty_or_not_found() {
    let _guard = lock().await;
    let (_mock, c) = connect(vec![
        reply(DISKS, json!({"result":[{"name":"sda"},{"size":"bad"}]})),
        reply(POOLS, json!({"result":null})),
        reply(VOLUMES, json!({"result":[{"mntpaths":42}]})),
    ])
    .await;
    assert!(matches!(c.disk_find("sda").await, Err(UgosError::Json(_))));
    assert!(matches!(c.pools().await, Err(UgosError::Json(_))));
    assert!(matches!(c.volumes().await, Err(UgosError::Json(_))));
}

#[tokio::test]
async fn storage_reads_preserve_server_rejections() {
    let _guard = lock().await;
    let paths = [DISKS, POOLS, VOLUMES, ATTRIBUTE, SMART, HISTORY, PLANS];
    let (mock, c) = connect(paths.into_iter().map(rejected).collect()).await;
    let dev = "/dev/sda";
    let errors = [
        c.disk_find(dev).await.unwrap_err(),
        c.pools().await.unwrap_err(),
        c.volumes().await.unwrap_err(),
        c.disk_attribute(dev).await.unwrap_err(),
        c.disk_smart(dev).await.unwrap_err(),
        c.disk_history(dev).await.unwrap_err(),
        c.disk_plans().await.unwrap_err(),
    ];
    for (path, error) in paths.into_iter().zip(errors) {
        assert!(
            matches!(error, UgosError::Api { code: 4999, .. }),
            "{path}: {error}"
        );
        let _ = one(&mock, "GET", path);
    }
}
