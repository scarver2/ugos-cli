//! Offline tests of the login and KVM HTTP boundaries.
#![allow(clippy::unwrap_used)]

use crate::api::kvm::{KvmApi, MemoryStatus};
use crate::error::UgosError;
use crate::test_support::{Mock, Route, Script, SecondKey, lock, rsa_pem};
use crate::types::kvm::VmDetail;
use crate::{Credentials, UgosClient};
use serde_json::{Value, json};

const LIST: &str = "/kvm/manager/ShowLocalVirtualList";
const PASSWORD: &str = "synthetic-password-only";

fn credentials() -> Credentials {
    Credentials {
        username: "fixture".into(),
        password: PASSWORD.into(),
        otp: None,
        otp_secret: None,
    }
}

fn script() -> Script {
    Script {
        requires_otp: false,
        first_public_key: rsa_pem().to_owned(),
        second_public_key: SecondKey::Omit,
        token_id: String::new(),
        expire_once: false,
        advance_clock_to: None,
    }
}

fn mock(routes: Vec<Route>) -> Mock {
    Mock::spawn_with(script(), routes)
}

fn route(path: &str, code: i32, data: Value) -> Route {
    Route {
        suffix: path.into(),
        code,
        data,
    }
}

fn inventory() -> Route {
    route(
        LIST,
        200,
        json!({"result": [
            {"virName": "wrong-id", "virDisplayName": "Neighbor"},
            {"virName": "target-id", "virDisplayName": "Lab"}
        ]}),
    )
}

async fn connect(server: &Mock) -> UgosClient {
    UgosClient::connect_for_test(server.base_url(), credentials())
        .await
        .unwrap()
}

#[tokio::test]
async fn login_rejection_is_typed_without_echoing_secrets_or_calling_kvm() {
    let _guard = lock().await;
    let server = mock(vec![route("/verify/login", 1003, json!({}))]);
    let result = UgosClient::connect_for_test(server.base_url(), credentials()).await;
    assert!(matches!(result, Err(UgosError::AuthFailed)));
    let error = result.map(|_| ()).unwrap_err();
    assert!(!error.to_string().contains(PASSWORD));
    let log = server.all();
    assert_eq!(log.len(), 2);
    assert!(log[0].path.ends_with("/verify/check"));
    assert!(log[1].path.ends_with("/verify/login"));
    assert!(!log[1].body.to_string().contains(PASSWORD));
}

#[tokio::test]
async fn missing_second_factor_stops_before_code_submission() {
    let _guard = lock().await;
    let challenge = json!({"enable_otp": true, "token_id": "pending"});
    let server = mock(vec![route("/verify/login", 200, challenge)]);
    let result = UgosClient::connect_for_test(server.base_url(), credentials()).await;
    assert!(matches!(result, Err(UgosError::OtpRequired)));
    assert_eq!(server.all().len(), 2);
    assert!(server.ending_with("/verify/code/login").is_empty());
}

#[tokio::test]
async fn missing_or_malformed_identity_prevents_destructive_calls() {
    let _guard = lock().await;
    for data in [
        json!({"result": []}),
        json!({"result": [{"virDisplayName": "Lab"}]}),
        json!({"result": [{"virName": "other", "virDisplayName": "Lab2"}]}),
    ] {
        let server = mock(vec![route(LIST, 200, data)]);
        let client = connect(&server).await;
        assert!(client.vm_delete("Lab").await.is_err());
        assert!(client.vm_stop("Lab", true).await.is_err());
        assert!(client.vm_reboot("Lab", true).await.is_err());
        assert!(client.snapshot_revert("Lab", "snap", false).await.is_err());
        assert_eq!(server.ending_with(LIST).len(), 4);
        assert_eq!(server.all().len(), 6);
    }
}

#[tokio::test]
async fn expired_checked_session_does_not_relogin_or_replay_delete() {
    let _guard = lock().await;
    let path = "/kvm/manager/DeleteVirtualMachine";
    let server = mock(vec![inventory(), route(path, 1024, json!({}))]);
    let client = connect(&server).await.without_reauthentication();
    let result = client.vm_delete("lab").await;
    assert!(matches!(result, Err(UgosError::LoginExpired)));
    assert_eq!(server.ending_with("/verify/login").len(), 1);
    assert_eq!(server.ending_with(path).len(), 1);
    assert_eq!(server.all().len(), 4);
}

#[tokio::test]
async fn lifecycle_requests_target_the_resolved_guest_once() {
    let _guard = lock().await;
    let paths = [
        "PowerOn",
        "Shutdown",
        "ForcedShutdown",
        "Reboot",
        "ForcedRestart",
        "DeleteVirtualMachine",
    ];
    let mut routes = vec![inventory()];
    for path in paths {
        let suffix = format!("/kvm/manager/{path}");
        routes.push(route(&suffix, 200, json!({"result": "ok"})));
    }
    let server = mock(routes);
    let client = connect(&server).await;
    client.vm_start("lab").await.unwrap();
    client.vm_stop("target-id", false).await.unwrap();
    client.vm_stop("LAB", true).await.unwrap();
    client.vm_reboot("Lab", false).await.unwrap();
    client.vm_reboot("target-id", true).await.unwrap();
    client.vm_delete("lab").await.unwrap();

    let log = server.all();
    assert_eq!(log.len(), 2 + 2 * paths.len());
    for ([list, hit], path) in log[2..].as_chunks::<2>().0.iter().zip(paths) {
        assert!(list.path.ends_with(LIST));
        assert_eq!(hit.method, "GET");
        assert!(hit.path.ends_with(&format!("/kvm/manager/{path}")));
        let request = hit.headers.lines().next().unwrap();
        assert!(request.contains("name=target-id"));
        assert!(!request.contains("wrong-id"));
        if path != "Reboot" {
            assert!(request.contains("virtualMachineDisplayName=Lab"));
        }
    }
}

#[tokio::test]
async fn missing_snapshot_never_reaches_delete_or_edit() {
    let _guard = lock().await;
    let list = "/kvm/manager/ShowListSnapshot";
    let server = mock(vec![inventory(), route(list, 200, json!({"result": []}))]);
    let client = connect(&server).await;
    let delete = client.snapshot_delete("lab", "unknown").await;
    let edit = client.snapshot_describe("lab", "unknown", "new").await;
    for result in [delete, edit] {
        assert!(matches!(
            result,
            Err(UgosError::NotFound {
                kind: "snapshot",
                ..
            })
        ));
    }
    assert_eq!(server.ending_with(list).len(), 2);
    assert_eq!(server.all().len(), 6);
}

#[tokio::test]
async fn resource_checks_preserve_warning_and_rejection_states() {
    let _guard = lock().await;
    let path = "/kvm/manager/CheckResource";
    for (status, expected) in [
        (0, MemoryStatus::Fits),
        (1, MemoryStatus::Tight),
        (2, MemoryStatus::TooMuch),
        (99, MemoryStatus::TooMuch),
    ] {
        let server = mock(vec![route(path, 200, json!({"memoryStatus": status}))]);
        let client = connect(&server).await;
        assert_eq!(client.check_memory(4096).await.unwrap(), expected);
        let hits = server.ending_with(path);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].headers.contains("memory=4096"));
    }
}

fn guest() -> VmDetail {
    serde_json::from_value(json!({
        "virtualMachineName": "target-id", "virtualMachineDisplayName": "Lab",
        "systemType":"linux", "systemVersion":"", "core":{"value":1},
        "memory":{"value":1_048_576}, "images":[], "dists":[], "networks":[],
        "device":{"usbController":0,"usbDevices":[],"graphicsCard":"virtio","bootType":"uefi"},
        "otherConfig":{"autoMaticStartUp":false,"keyboardLanguage":"en-us","shareDirectory":[]},
        "storageName":"Lab SSD","storageUUID":""
    }))
    .unwrap()
}

#[tokio::test]
async fn missing_volume_blocks_create_and_update() {
    let _guard = lock().await;
    let path = "/kvm/storage/ShowStorageList";
    let server = mock(vec![route(path, 200, json!({"result": []}))]);
    let client = connect(&server).await;
    let spec = guest();
    let create = client.vm_create_once(&spec).await.map(|_| ());
    let update = client.vm_update(&spec).await;
    for result in [create, update] {
        assert!(matches!(
            result,
            Err(UgosError::NotFound {
                kind: "storage volume",
                ..
            })
        ));
    }
    assert_eq!(server.ending_with(path).len(), 2);
    assert_eq!(server.all().len(), 4);
}

#[tokio::test]
async fn volume_label_is_resolved_before_sending_guest_writes() {
    let _guard = lock().await;
    let volumes = json!({"result": [{
        "name": "volume2", "label": "Lab SSD", "health": 0, "status": 0,
        "totalCapacity": 4096, "availableCapacity": 2048, "uuid": "ssd-id",
        "path": "/volume2", "filesystem": "btrfs"
    }]});
    let create = "/kvm/manager/CreateVirtualMachine";
    let update = "/kvm/manager/UpdateVirtualMachine";
    let server = mock(vec![
        route("/kvm/storage/ShowStorageList", 200, volumes),
        route(create, 200, json!({"result": "created-id"})),
        route(update, 200, json!({"result": "ok"})),
    ]);
    let client = connect(&server).await;
    let spec = guest();
    assert_eq!(client.vm_create_once(&spec).await.unwrap(), "created-id");
    client.vm_update(&spec).await.unwrap();
    assert_eq!(spec.storage_uuid, "");
    assert_eq!(spec.storage_name, "Lab SSD");
    for path in [create, update] {
        let hits = server.ending_with(path);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].method, "POST");
        assert_eq!(hits[0].body["storageUUID"], "ssd-id");
        assert_eq!(hits[0].body["storageName"], "volume2");
        assert_eq!(hits[0].body["virtualMachineName"], "target-id");
    }
    assert_eq!(server.all().len(), 6);
}

#[tokio::test]
async fn attached_network_reports_dependents_without_retrying_delete() {
    let _guard = lock().await;
    let delete = "/kvm/network/DeleteNetwork";
    let usage = "/kvm/network/CheckNetwork";
    let server = mock(vec![
        route(delete, 3000, json!({})),
        route(usage, 200, json!({"result": ["Lab", "Neighbor"]})),
    ]);
    let client = connect(&server).await;
    let error = client.network_delete("private").await.unwrap_err();
    assert!(matches!(
        error,
        UgosError::OperationFailed(message) if message.contains("Lab, Neighbor")
    ));
    let hits = server.all();
    assert_eq!(hits.len(), 4);
    assert!(hits[2].path.ends_with(delete));
    assert!(hits[3].path.ends_with(usage));
    for hit in &hits[2..] {
        assert!(hit.headers.contains("name=private"));
    }
}

fn ok(path: &str, result: Value) -> Route {
    let mut data = json!({});
    data["result"] = result;
    route(path, 200, data)
}

fn once(server: &Mock, method: &str, path: &str) -> crate::test_support::Hit {
    let mut hits = server.ending_with(path);
    assert_eq!(hits.len(), 1, "{path}");
    let hit = hits.pop().unwrap();
    assert_eq!(hit.method, method);
    hit
}

fn get_once(server: &Mock, path: &str, params: &[&str]) {
    let hit = once(server, "GET", path);
    let target = hit.headers.split_whitespace().nth(1).unwrap();
    let query = target.split_once('?').map_or("", |(_, q)| q);
    for param in params {
        assert!(
            query.split('&').any(|pair| pair == *param),
            "{path}: missing {param}"
        );
    }
}

const SHOW: &str = "/kvm/manager/ShowLocalVirtualMachine";
const CREATE: &str = "/kvm/manager/CreateVirtualMachine";
const CHECK: &str = "/kvm/manager/CheckVirName";
const MEMORY: &str = "/kvm/manager/CheckResource";

#[tokio::test]
async fn inventory_preserves_unknown_state_and_disk_paths_without_inventing_missing_data() {
    let _guard = lock().await;
    let mut detail = json!(guest());
    detail["dists"] = json!([
        {"bus": "virtio", "size": 64, "order": 1, "path": "/volume2/lab.qcow2"},
        {"bus": "sata", "size": 128, "order": 2, "path": "/volume3/lab.future"},
        {"bus": "sata", "size": 256, "order": 3}
    ]);
    let host = "/kvm/manager/ShowNativeInfo";
    let overview = "/kvm/manager/ShowOverview";
    let server = mock(vec![
        ok(
            LIST,
            json!([{"virName": "other", "virDisplayName": "Other"}, {"virName": "target-id", "virDisplayName": "Lab", "status": "future-state"}]),
        ),
        route(SHOW, 200, detail),
        route(host, 200, json!({"cores": 4, "memory": 8192})),
        route(overview, 200, json!({"hostStats": {"hostTotalMem": 8192}})),
    ]);
    let c = connect(&server).await;
    let list = c.vm_list().await.unwrap();
    assert_eq!(list[0].status, "");
    assert_eq!(list[1].status, "future-state");
    let vm = c.vm_show("lab").await.unwrap();
    assert_eq!(vm.virtual_machine_name, list[1].vir_name);
    assert_eq!(vm.virtual_machine_display_name, "Lab");
    assert_eq!(vm.dists[0].path, "/volume2/lab.qcow2");
    assert_eq!(vm.dists[1].path, "/volume3/lab.future");
    assert_eq!(vm.dists[2].path, "");
    let info = c.host_info().await.unwrap();
    assert_eq!((info.cores, info.memory), (4, 8192));
    assert_eq!(c.overview().await.unwrap().host_stats.host_total_mem, 8192);
    assert_eq!(server.ending_with(LIST).len(), 2);
    get_once(&server, SHOW, &["name=target-id"]);
    get_once(&server, host, &[]);
    get_once(&server, overview, &[]);
}

#[tokio::test]
async fn create_returns_newest_matching_guest_not_the_ack_or_newest_neighbor() {
    let _guard = lock().await;
    let server = mock(vec![
        ok(CREATE, json!("ack")),
        ok(
            LIST,
            json!([
                {"virName": "old", "virDisplayName": "Lab", "createTime": 1},
                {"virName": "new", "virDisplayName": "Lab", "createTime": 2},
                {"virName": "other", "virDisplayName": "Other", "createTime": 3}
            ]),
        ),
    ]);
    let mut spec = guest();
    spec.storage_uuid = "vol-id".into();
    assert_eq!(
        connect(&server).await.vm_create(&spec).await.unwrap(),
        "new"
    );
    assert_eq!(once(&server, "POST", CREATE).body, json!(spec));
    get_once(&server, LIST, &[]);
    assert_eq!(server.all().len(), 4);
}

#[tokio::test]
async fn failed_create_prefers_collision_then_memory_then_original_error() {
    let _guard = lock().await;
    for (taken, status, message) in [
        (true, 2, "already exists"),
        (false, 2, "1024 MiB"),
        (false, 0, ""),
    ] {
        let server = mock(vec![
            route(CREATE, 3000, json!({})),
            ok(CHECK, json!(taken)),
            route(MEMORY, 200, json!({"memoryStatus":status})),
        ]);
        let mut spec = guest();
        spec.storage_uuid = "vol-id".into();
        let err = connect(&server).await.vm_create(&spec).await.unwrap_err();
        if message.is_empty() {
            assert!(matches!(err, UgosError::Api { code: 3000, .. }));
        } else {
            assert!(matches!(err,UgosError::OperationFailed(m) if m.contains(message)));
        }
        let _ = once(&server, "POST", CREATE);
        assert_eq!(
            once(&server, "POST", CHECK).body,
            json!({"name": "", "virtualMachineDisplayName": "Lab"})
        );
        if !taken {
            get_once(&server, MEMORY, &["memory=1073741824"]);
        }
        assert_eq!(server.all().len(), if taken { 4 } else { 5 });
    }
}

#[tokio::test]
async fn failed_start_diagnoses_memory_without_replaying_power_on() {
    let _guard = lock().await;
    let power = "/kvm/manager/PowerOn";
    for (status, message) in [(1, "more than is free"), (2, "more than this NAS has")] {
        let server = mock(vec![
            inventory(),
            route(power, 3004, json!({})),
            route(SHOW, 200, json!(guest())),
            route(MEMORY, 200, json!({"memoryStatus":status})),
        ]);
        let err = connect(&server).await.vm_start("Lab").await.unwrap_err();
        assert!(
            matches!(err,UgosError::OperationFailed(m) if m.contains(message) && m.contains("1024 MiB"))
        );
        get_once(&server, power, &["name=target-id"]);
        get_once(&server, MEMORY, &["memory=1073741824"]);
    }
}

#[tokio::test]
async fn snapshot_lifecycle_uses_distinct_guest_snapshot_and_display_identifiers() {
    let _guard = lock().await;
    let list = "/kvm/manager/ShowListSnapshot";
    let create = "/kvm/manager/GenerateSnapshot";
    let edit = "/kvm/manager/EditSnapshot";
    let revert = "/kvm/manager/RevertSnapshot";
    let delete = "/kvm/manager/DeleteSnapshot";
    let server = mock(vec![
        inventory(),
        ok(
            list,
            json!([{"name": "s1", "displayName": "Before", "virName": "target-id"}]),
        ),
        route(create, 200, json!({"snapshotDisplayName": "Before"})),
        ok(edit, json!("ok")),
        ok(revert, json!("ok")),
        ok(delete, json!("ok")),
    ]);
    let c = connect(&server).await;
    assert_eq!(c.snapshot_create("Lab").await.unwrap(), "Before");
    assert_eq!(c.snapshot_list("Lab").await.unwrap()[0].name, "s1");
    c.snapshot_describe("Lab", "s1", "baseline").await.unwrap();
    c.snapshot_revert("Lab", "s1", true).await.unwrap();
    c.snapshot_delete("Lab", "s1").await.unwrap();
    get_once(
        &server,
        create,
        &["name=target-id", "virtualMachineDisplayName=Lab"],
    );
    get_once(
        &server,
        revert,
        &[
            "virtualMachineName=target-id",
            "snapshotName=s1",
            "createSnapshot=true",
        ],
    );
    get_once(
        &server,
        delete,
        &["name=s1", "virtualMachineDisplayName=Before"],
    );
    assert_eq!(
        once(&server, "POST", edit).body,
        json!({"name": "s1", "description": "baseline"})
    );
    let hits = server.ending_with(list);
    assert_eq!(hits.len(), 3);
    for hit in hits {
        assert_eq!(hit.method, "GET");
        assert!(
            hit.headers
                .lines()
                .next()
                .unwrap()
                .contains("name=target-id")
        );
    }
    assert_eq!(server.all().len(), 2 + 5 + 3 + 4);
}

#[tokio::test]
async fn denied_inventory_and_malformed_write_ack_are_not_retried() {
    let _guard = lock().await;
    let server = mock(vec![
        route(LIST, 403, json!({})),
        ok(CREATE, json!({"unexpected":true})),
    ]);
    let c = connect(&server).await;
    assert!(matches!(
        c.vm_delete("Lab").await,
        Err(UgosError::Api { code: 403, .. })
    ));
    let mut spec = guest();
    spec.storage_uuid = "vol-id".into();
    assert!(matches!(
        c.vm_create_once(&spec).await,
        Err(UgosError::Json(_))
    ));
    get_once(&server, LIST, &[]);
    let _ = once(&server, "POST", CREATE);
    assert_eq!(server.all().len(), 4);
}

#[tokio::test]
async fn caller_timeout_after_create_submission_leaves_one_ambiguous_write() {
    let _guard = lock().await;
    let server = Mock::spawn_with_stall(script(), vec![], Some(CREATE));
    let c = connect(&server).await;
    let mut spec = guest();
    spec.storage_uuid = "vol-id".into();
    let result =
        tokio::time::timeout(std::time::Duration::from_secs(1), c.vm_create_once(&spec)).await;
    assert!(result.is_err());
    assert_eq!(once(&server, "POST", CREATE).body, json!(spec));
    assert_eq!(server.all().len(), 3);
}

#[tokio::test]
async fn storage_inventory_usage_and_mutations_keep_the_volume_uuid() {
    let _guard = lock().await;
    let list = "/kvm/storage/ShowLocalStorageList";
    let usage = "/kvm/storage/ShowLocalStorageUsageList";
    let check = "/kvm/storage/CheckStorage";
    let add = "/kvm/storage/AddStorage";
    let delete = "/kvm/storage/DeleteStorage";
    let server = mock(vec![
        ok(
            list,
            json!([{"name": "vol", "label": "SSD", "health": 0, "status": 0,
                "totalCapacity": 4096, "availableCapacity": 2048, "uuid": "vol-id", "path": "/vol", "filesystem": "btrfs"}]),
        ),
        ok(
            usage,
            json!([{"name": "vol", "vmUsages": [{"virName": "target-id", "usedCapacity": 512}]}]),
        ),
        ok(check, json!(["Lab"])),
        ok(add, json!("ok")),
        ok(delete, json!("ok")),
    ]);
    let c = connect(&server).await;
    let vol = &c.storage_list().await.unwrap()[0];
    assert_eq!(vol.path, "/vol");
    let usages = c.storage_usage_list().await.unwrap();
    assert_eq!(usages[0].name, vol.name);
    let vm = &usages[0].vm_usages[0];
    assert_eq!(vm.vir_name, "target-id");
    assert_eq!(vm.used_capacity, 512);
    assert_eq!(
        c.storage_check_usage(&vol.name, &vol.uuid).await.unwrap(),
        ["Lab"]
    );
    c.storage_add(&vol.name, &vol.uuid).await.unwrap();
    c.storage_delete(&vol.name, &vol.uuid).await.unwrap();
    assert_eq!(
        once(&server, "POST", add).body,
        json!({"storageName": "vol", "storageUUID": "vol-id"})
    );
    for path in [check, delete] {
        get_once(&server, path, &["name=vol", "uuid=vol-id"]);
    }
    for path in [list, usage] {
        get_once(&server, path, &[]);
    }
}

const IMAGES: &str = "/kvm/image/ShowImageList";
fn images() -> Route {
    ok(
        IMAGES,
        json!([{"id": 7, "fileName": "lab.iso", "imageName": "Lab", "fileSize": 16,
            "progress": 100, "state": "completed", "imageType": "iso", "path": "/vol/lab.iso"}]),
    )
}

#[tokio::test]
async fn image_queries_and_writes_distinguish_display_name_file_and_path() {
    let _guard = lock().await;
    let check = "/kvm/image/CheckImageName";
    let usage = "/kvm/image/CheckImageUsage";
    let register = "/kvm/image/UploadPath";
    let delete = "/kvm/image/DeleteImage";
    let server = mock(vec![
        images(),
        ok(check, json!(true)),
        ok(usage, json!(["LabVM"])),
        ok(register, json!("ok")),
        ok(delete, json!("ok")),
    ]);
    let c = connect(&server).await;
    let image = &c.image_list().await.unwrap()[0];
    assert_eq!(image.image_type, "iso");
    assert_eq!(image.path, "/vol/lab.iso");
    assert!(c.image_check_name(&image.image_name).await.unwrap());
    assert_eq!(
        c.image_check_usage(&image.image_name).await.unwrap(),
        ["LabVM"]
    );
    c.image_register(&image.path, &image.image_name, &image.file_name)
        .await
        .unwrap();
    c.image_delete(&image.file_name, &image.image_name)
        .await
        .unwrap();
    get_once(&server, IMAGES, &[]);
    for path in [check, usage] {
        get_once(&server, path, &["name=Lab"]);
    }
    get_once(&server, delete, &["fileName=lab.iso", "imageName=Lab"]);
    assert_eq!(
        once(&server, "POST", register).body,
        json!({"path": "/vol/lab.iso", "imageName": "Lab", "fileName": "lab.iso"})
    );
}

#[tokio::test]
async fn loopback_download_renames_colliding_image_and_reports_upload_completion() {
    let _guard = lock().await;
    let upload = "/kvm/image/UploadUpk";
    let server = mock(vec![images(), ok(upload, json!("ok"))]);
    let c = connect(&server).await;
    let url = format!("{}/lab.iso", server.base_url());
    let progress = std::sync::Mutex::new(Vec::new());
    let name = c
        .image_upload_url(&url, "Installer", &|done, total| {
            progress.lock().unwrap().push((done, total));
        })
        .await
        .unwrap();
    assert_eq!(name, "lab-2.iso");
    let events = progress.into_inner().unwrap();
    assert!(events[0].0 > 0);
    assert_eq!(events[0].1, 0);
    assert_eq!(events.last(), Some(&(1, 1)));
    get_once(&server, "/lab.iso", &[]);
    get_once(&server, IMAGES, &[]);
    assert!(
        once(&server, "POST", upload)
            .headers
            .contains("multipart/form-data")
    );
}

#[tokio::test]
async fn network_detail_round_trips_and_conflicts_trigger_one_name_check() {
    let _guard = lock().await;
    let list = "/kvm/network/ShowNetworkList";
    let show = "/kvm/network/GetNetworkByName";
    let create = "/kvm/network/CreateNetwork";
    let update = "/kvm/network/UpdateNetwork";
    let delete = "/kvm/network/DeleteNetwork";
    let check = "/kvm/network/CheckName";
    let network = crate::types::kvm::NetworkDetail {
        network_name: "private".into(),
        network_uuid: "net-id".into(),
        ..Default::default()
    };
    let server = mock(vec![
        ok(list, json!([])),
        ok(show, json!(network)),
        ok(create, json!("ok")),
        ok(update, json!("ok")),
        ok(delete, json!("ok")),
    ]);
    let c = connect(&server).await;
    assert!(c.network_list().await.unwrap().is_empty());
    let net = c.network_show("private").await.unwrap();
    c.network_create(&net).await.unwrap();
    c.network_update(&net).await.unwrap();
    c.network_delete(&net.network_name).await.unwrap();
    for path in [create, update] {
        assert_eq!(once(&server, "POST", path).body, json!(network));
    }
    for path in [show, delete] {
        get_once(&server, path, &["name=private"]);
    }
    let conflict = mock(vec![route(create, 3004, json!({})), ok(check, json!(true))]);
    let err = connect(&conflict)
        .await
        .network_create(&net)
        .await
        .unwrap_err();
    assert!(matches!(err,UgosError::OperationFailed(m) if m.contains("'private' already exists")));
    assert_eq!(
        once(&conflict, "POST", check).body,
        json!({"name": "private"})
    );
    assert_eq!(conflict.all().len(), 4);
}

#[tokio::test]
async fn devices_console_and_ova_use_resolved_identity() {
    let _guard = lock().await;
    let devices = "/kvm/passthrough/devices";
    let usb = "/kvm/usb/USBList";
    let vnc = "/kvm/vnc/ListAllLink";
    let generate = "/kvm/vnc/GenerateNoVNClink";
    let export = "/kvm/manager/ExportOVA";
    let parse = "/kvm/manager/ParseOvaFile";
    let server = mock(vec![
        inventory(),
        ok(devices, json!([{"slot": 3}])),
        ok(usb, json!([])),
        ok(vnc, json!([])),
        ok(generate, json!("fixture-link")),
        ok(export, json!("ok")),
        route(parse, 200, json!(guest())),
    ]);
    let c = connect(&server).await;
    assert_eq!(c.passthrough_devices().await.unwrap()[0]["slot"], 3);
    assert!(c.usb_list("Lab").await.unwrap().is_empty());
    assert!(c.vnc_list("Lab").await.unwrap().is_empty());
    assert_eq!(
        c.vnc_generate("Lab", "/console").await.unwrap(),
        "fixture-link"
    );
    c.ova_export("Lab", "vol", "vol-id", "/lab.ova")
        .await
        .unwrap();
    assert_eq!(
        c.ova_parse("/lab.ova").await.unwrap().virtual_machine_name,
        "target-id"
    );
    get_once(&server, usb, &["vmName=target-id"]);
    get_once(&server, vnc, &["virName=target-id"]);
    assert_eq!(
        once(&server, "POST", generate).body,
        json!({"virName": "target-id", "type": 0, "sourceUrl": "/console"})
    );
    assert_eq!(
        once(&server, "POST", export).body,
        json!({"virtualName": "target-id", "storageName": "vol", "storageUUID": "vol-id", "ovaPath": "/lab.ova"})
    );
    assert_eq!(
        once(&server, "POST", parse).body,
        json!({"ovaPath": "/lab.ova"})
    );
}

#[tokio::test]
async fn log_queries_send_pagination_and_default_sort() {
    let _guard = lock().await;
    let search = "/kvm/logs/PageSearchLogs";
    let operators = "/kvm/logs/GetAllOperator";
    let server = mock(vec![
        route(search, 200, json!({"total": 31})),
        ok(operators, json!(["fixture"])),
    ]);
    let c = connect(&server).await;
    assert_eq!(c.log_search(2, 20).await.unwrap().total, 31);
    assert_eq!(c.log_operators().await.unwrap(), ["fixture"]);
    c.heartbeat().await.unwrap();
    get_once(&server, "/verify/heartbeat", &[]);
    get_once(&server, operators, &[]);
    assert_eq!(
        once(&server, "POST", search).body,
        json!({"pageNum": 2, "pageSize": 20, "operator": "", "startTime": "", "endTime": "", "createTimeSort": "desc", "operatorSort": ""})
    );
}
