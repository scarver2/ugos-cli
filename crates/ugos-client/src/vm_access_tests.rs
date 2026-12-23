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

fn mock(routes: Vec<Route>) -> Mock {
    Mock::spawn_with(
        Script {
            requires_otp: false,
            first_public_key: rsa_pem().to_owned(),
            second_public_key: SecondKey::Omit,
            token_id: String::new(),
            expire_once: false,
            advance_clock_to: None,
        },
        routes,
    )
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
    for (pair, path) in log[2..].chunks_exact(2).zip(paths) {
        assert!(pair[0].path.ends_with(LIST));
        let hit = &pair[1];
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
    assert!(spec.storage_uuid.is_empty());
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
