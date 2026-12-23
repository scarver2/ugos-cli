//! Tests of the diagnostic report, from fixtures only. Every name, address and
//! number here is made up.
#![allow(clippy::unwrap_used, clippy::panic)]

use serde_json::{Value, json};

use super::ssh::key_permissions;
use super::{Miss, Observations, READS, VmRead, evaluate, report};
use crate::types::doctor::{Evidence, Finding, PathMeta, Report, SshPath, Status, Support};

const NOW: i64 = 1_800_000_000;

fn from<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).unwrap()
}

fn machine_json(model: &str, build: &str, beta: bool) -> Value {
    json!({
        "common": {
            "nas_name": "example-nas", "model": model, "system_version": build,
            "beta": beta, "serial": "EXAMPLE0000", "nas_owner": "-"
        },
        "hardware": {
            "cpu": [{"model": "Intel(R) Example CPU", "core": 4, "thread": 4}],
            "mem": [{"size": 8_589_934_592_i64}],
            "net": [], "gpu": null, "ups": null, "usb": null
        }
    })
}

fn vm_detail(path: &str) -> Value {
    json!({
        "virtualMachineName": "00000000-0000-4000-8000-000000000001",
        "virtualMachineDisplayName": "example-vm",
        "systemType": "linux", "systemVersion": "",
        "core": {"value": 2}, "memory": {"value": 2_097_152},
        "images": [],
        "dists": [{"bus": "virtio", "size": 10_485_760, "dev": "vda", "path": path, "order": 1}],
        "networks": [],
        "device": {"usbController": 0, "usbDevices": [], "graphicsCard": "virtio", "bootType": "uefi"},
        "otherConfig": {"autoMaticStartUp": false, "keyboardLanguage": "en", "shareDirectory": []},
        "storageName": "volume1"
    })
}

fn overview_json(status: &str) -> Value {
    json!({
        "hostStats": {"cpuUtil": 3.0, "hostTotalMem": 17_179_869_184_i64,
                      "totalUsedMem": 4_294_967_296_i64, "vmUsedMem": 2_147_483_648_i64},
        "vmList": [{"virName": "00000000-0000-4000-8000-000000000001",
                    "virDisplayName": "example-vm", "storageName": "volume1", "status": status}]
    })
}

fn storage_json() -> Value {
    json!([{"name": "volume1", "label": "Volume 1", "health": 0, "status": 0,
            "totalCapacity": 1_099_511_627_776_i64, "availableCapacity": 549_755_813_888_i64,
            "uuid": "11111111-2222-4333-8444-555555555555", "path": "/volume1",
            "filesystem": "btrfs", "virCount": 1}])
}

fn terminal(ssh_on: bool) -> crate::types::hw::Terminal {
    crate::types::hw::Terminal {
        ssh: crate::types::hw::Ssh {
            enable: if ssh_on { 1 } else { 2 },
            port: 22,
            permit_lan_access_only: 1,
            ..crate::types::hw::Ssh::default()
        },
        telnet: crate::types::hw::Telnet::default(),
    }
}

/// A healthy NAS of a model and build this project validated.
fn good() -> Observations {
    Observations {
        machine: Ok(from(machine_json("DXP480T Plus", "1.20.0.0142", false))),
        kvm_host: Ok(from(json!({"cores": 4, "memory": 17_179_869_184_i64}))),
        kvm_overview: Ok(from(overview_json("running"))),
        kvm_storage: Ok(from(storage_json())),
        vms: vec![VmRead {
            id: "00000000-0000-4000-8000-000000000001".into(),
            name: "example-vm".into(),
            status: "running".into(),
            storage: "volume1".into(),
            detail: Ok(from(vm_detail("/volume1/@kvm/example-vm/disk1.qcow2"))),
        }],
        docker_engine: Ok("online".into()),
        terminal: Ok(terminal(false)),
        ifaces: Ok(from(json!([{"interface": "eth0", "label": "LAN1"}]))),
        net_settings: Ok(from(
            json!({"general": {"dns": ["192.0.2.53"], "dns_mode": 1}}),
        )),
        services: Ok(from(json!([{"name": "SMB", "type": 1}]))),
    }
}

fn finding<'a>(r: &'a Report, id: &str) -> &'a Finding {
    r.findings
        .iter()
        .find(|f| f.id == id)
        .unwrap_or_else(|| panic!("no finding {id}"))
}

fn support(r: &Report, name: &str) -> Support {
    r.capabilities
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no capability {name}"))
        .support
}

#[test]
fn a_validated_model_and_build_passes_and_says_where_that_comes_from() {
    let r = evaluate(&good(), NOW);
    let f = finding(&r, "firmware.validated");
    assert_eq!(f.status, Status::Pass);
    assert_eq!(f.evidence, Evidence::SourceDerived);
    assert_eq!(r.inventory.model, "DXP480T Plus");
    assert_eq!(r.inventory.architecture, "x86_64");
    assert!(r.findings.iter().all(|f| f.observed_at == NOW));
}

#[test]
fn an_untested_build_or_model_is_unknown_not_failed() {
    let mut o = good();
    o.machine = Ok(from(machine_json("DXP480T Plus", "9.9.9.0001", false)));
    let f = finding(&evaluate(&o, NOW), "firmware.validated").clone();
    assert_eq!(f.status, Status::Unknown);
    assert!(f.next_step.is_some());

    o.machine = Ok(from(machine_json("EXAMPLE9000", "1.20.0.0142", false)));
    assert_eq!(
        finding(&evaluate(&o, NOW), "firmware.validated").status,
        Status::Unknown
    );

    o.machine = Ok(from(machine_json("DXP4800 Plus", "1.14.2.0001", false)));
    let f = finding(&evaluate(&o, NOW), "firmware.validated").clone();
    assert_eq!(f.status, Status::Unknown);
    assert_eq!(f.evidence, Evidence::CommunityClaim);
}

#[test]
fn a_beta_build_is_a_warning() {
    let mut o = good();
    o.machine = Ok(from(machine_json("DXP480T Plus", "1.20.0.0142", true)));
    assert_eq!(
        finding(&evaluate(&o, NOW), "firmware.channel").status,
        Status::Warn
    );
}

#[test]
fn notes_about_another_model_are_not_shown() {
    let r = evaluate(&good(), NOW);
    let f = finding(&r, "model.notes");
    assert_eq!(f.status, Status::NotApplicable);
    let all = serde_json::to_string(&r.findings).unwrap();
    for word in ["DXP6800", "PCIe", "NVMe", "BIOS", "firmware-menu"] {
        assert!(!all.contains(word), "{word} leaked into {all}");
    }
}

#[test]
fn notes_for_the_model_they_describe_are_a_community_claim() {
    let mut o = good();
    o.machine = Ok(from(machine_json("DXP6800 Pro", "1.0.0.0001", false)));
    let r = evaluate(&o, NOW);
    let f = finding(&r, "model.notes");
    assert_eq!(f.status, Status::Unknown);
    assert_eq!(f.evidence, Evidence::CommunityClaim);
    assert!(
        f.next_step
            .as_ref()
            .unwrap()
            .contains("docs/diagnostics.md")
    );
}

#[test]
fn denied_reads_are_unavailable_and_name_the_privilege() {
    let mut o = good();
    o.machine = Err(Miss::Denied);
    o.terminal = Err(Miss::Denied);
    let r = evaluate(&o, NOW);
    for id in [
        "system.identity",
        "firmware.validated",
        "model.notes",
        "ssh.service",
        "ssh.key_permissions",
        "ssh.access_policy",
    ] {
        let f = finding(&r, id);
        assert_eq!(f.status, Status::Unavailable, "{id}");
        assert_eq!(
            f.missing.as_deref(),
            Some("an administrator account"),
            "{id}"
        );
    }
    assert_eq!(support(&r, "system.read"), Support::Unknown);
    // Nothing that could not be read is called a failure.
    assert_eq!(r.summary.fail, 0);
}

#[test]
fn a_missing_app_is_unavailable_and_a_failing_one_fails() {
    let mut o = good();
    o.kvm_host = Err(Miss::AppMissing);
    o.kvm_overview = Err(Miss::AppMissing);
    o.kvm_storage = Err(Miss::AppMissing);
    o.vms.clear();
    o.docker_engine = Err(Miss::AppFailing("engine stopped".into()));
    let r = evaluate(&o, NOW);
    let f = finding(&r, "kvm.app");
    assert_eq!(f.status, Status::Unavailable);
    assert_eq!(f.missing.as_deref(), Some("the Virtual Machine app"));
    assert_eq!(support(&r, "kvm.read"), Support::Unsupported);
    assert_eq!(support(&r, "kvm.run_vm"), Support::Unsupported);
    assert_eq!(finding(&r, "docker.engine").status, Status::Fail);
}

#[test]
fn an_answer_from_another_api_proves_nothing_about_an_operation() {
    let mut o = good();
    o.docker_engine = Err(Miss::AppMissing);
    o.kvm_overview = Ok(from(overview_json("shutoff")));
    let r = evaluate(&o, NOW);
    // The machine and KVM reads answered, yet Docker is not supported...
    assert_eq!(support(&r, "system.read"), Support::Supported);
    assert_eq!(support(&r, "docker.read"), Support::Unsupported);
    // ...no change is assumed allowed because a read worked...
    assert_eq!(support(&r, "kvm.change"), Support::Unknown);
    assert_eq!(support(&r, "docker.change"), Support::Unknown);
    // ...and the KVM app answering does not show that a guest can start.
    assert_eq!(support(&r, "kvm.run_vm"), Support::Unknown);
    assert_eq!(
        support(&evaluate(&good(), NOW), "kvm.run_vm"),
        Support::Supported
    );
}

#[test]
fn vm_disks_carry_format_and_volume_and_a_stray_one_is_flagged() {
    let r = evaluate(&good(), NOW);
    assert_eq!(finding(&r, "kvm.vm_disks").status, Status::Pass);
    let d = &r.vms[0].disks[0];
    assert_eq!(
        (d.format.as_str(), d.volume.as_deref()),
        ("qcow2", Some("volume1"))
    );
    assert_eq!(r.vms[0].boot, "uefi");

    let mut o = good();
    // `/volume10` must not count as being on `/volume1`.
    o.vms[0].detail = Ok(from(vm_detail("/volume10/elsewhere/disk.img")));
    let r = evaluate(&o, NOW);
    assert_eq!(finding(&r, "kvm.vm_disks").status, Status::Warn);
    assert_eq!(r.vms[0].disks[0].format, "unknown");
    assert_eq!(r.vms[0].disks[0].volume.as_deref(), Some(""));

    o.vms.clear();
    assert_eq!(
        finding(&evaluate(&o, NOW), "kvm.vm_disks").status,
        Status::NotApplicable
    );
}

#[test]
fn missing_host_usage_and_private_error_details_do_not_escape() {
    let mut o = good();
    o.kvm_overview = Ok(from(
        json!({"hostStats":{"hostTotalMem":8_589_934_592_i64},"vmList":[]}),
    ));
    o.machine = Err(Miss::from(crate::error::UgosError::Socket(
        "https://nas.invalid:9443/private".into(),
    )));
    o.docker_engine = Err(Miss::from(crate::error::UgosError::AppServiceError(
        "nas.invalid".into(),
    )));
    let report = evaluate(&o, NOW);
    assert_eq!(finding(&report, "kvm.capacity").status, Status::Unknown);
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("nas.invalid")
    );
}

#[test]
fn disk_hints_require_details_and_use_the_longest_mount_prefix() {
    let mut o = good();
    let mut detail = vm_detail("/volume1/disk.qcow2");
    detail["dists"] = json!([]);
    o.vms[0].detail = Ok(from(detail));
    assert_eq!(
        finding(&evaluate(&o, NOW), "kvm.vm_disks").status,
        Status::Unknown
    );

    let mut volumes = storage_json();
    let mut nested = volumes[0].clone();
    nested["path"] = json!("/volume1/nested/");
    nested["name"] = json!("nested");
    volumes.as_array_mut().unwrap().push(nested);
    o.kvm_storage = Ok(from(volumes));
    o.vms[0].detail = Ok(from(vm_detail("/volume1/nested/disk.img")));
    let r = evaluate(&o, NOW);
    assert_eq!(r.vms[0].disks[0].volume.as_deref(), Some("nested"));
    assert_eq!(finding(&r, "kvm.vm_disks").status, Status::Unknown);
}

#[test]
fn missing_identity_and_unknown_ssh_are_inconclusive() {
    for (model, build) in [("", "1"), ("DXP", " "), ("", "")] {
        let mut o = good();
        o.machine = Ok(from(machine_json(model, build, false)));
        o.terminal.as_mut().unwrap().ssh.enable = 0;
        let r = evaluate(&o, NOW);
        for id in [
            "system.identity",
            "ssh.service",
            "ssh.key_permissions",
            "ssh.access_policy",
        ] {
            assert_eq!(finding(&r, id).status, Status::Unknown, "{id}");
        }
    }
}

#[test]
fn disk_reads_keep_the_reason_for_missing_evidence() {
    for (miss, status) in [
        (Miss::Denied, Status::Unavailable),
        (Miss::AppMissing, Status::Unavailable),
        (Miss::AppFailing("down".into()), Status::Fail),
        (Miss::Other("timeout".into()), Status::Unknown),
    ] {
        for storage in [true, false] {
            let mut o = good();
            if storage {
                o.kvm_storage = Err(miss.clone());
            } else {
                o.vms[0].detail = Err(miss.clone());
            }
            let r = evaluate(&o, NOW);
            let f = finding(&r, "kvm.vm_disks");
            assert_eq!(f.status, status);
            if miss == Miss::Denied {
                assert_eq!(f.missing.as_deref(), Some("an administrator account"));
            }
            if storage {
                assert!(r.vms[0].disks[0].volume.is_none());
            }
        }
    }
}

#[test]
fn low_host_memory_is_a_warning() {
    let mut o = good();
    o.kvm_overview = Ok(from(json!({
        "hostStats": {"hostTotalMem": 8_589_934_592_i64, "totalUsedMem": 8_000_000_000_i64},
        "vmList": []
    })));
    assert_eq!(
        finding(&evaluate(&o, NOW), "kvm.capacity").status,
        Status::Warn
    );
}

#[test]
fn ssh_checks_do_not_apply_with_ssh_off_and_are_unavailable_with_it_on() {
    let r = evaluate(&good(), NOW);
    assert_eq!(
        finding(&r, "ssh.key_permissions").status,
        Status::NotApplicable
    );
    assert_eq!(
        finding(&r, "ssh.access_policy").status,
        Status::NotApplicable
    );

    let mut o = good();
    o.terminal = Ok(terminal(true));
    let r = evaluate(&o, NOW);
    let f = finding(&r, "ssh.key_permissions");
    assert_eq!(f.status, Status::Unavailable);
    assert!(f.missing.as_ref().unwrap().contains("modes and owners"));
}

fn meta(role: SshPath, mode: u32) -> PathMeta {
    PathMeta {
        role,
        mode,
        owned_by_account: true,
        owned_by_root: false,
    }
}

#[test]
fn ssh_permission_drift_is_judged_from_metadata() {
    let tidy = [
        meta(SshPath::Home, 0o755),
        meta(SshPath::SshDir, 0o700),
        meta(SshPath::AuthorizedKeys, 0o600),
    ];
    assert_eq!(key_permissions(&tidy, NOW).status, Status::Pass);

    // The drift the community script undoes: a group-writable home folder.
    let mut drift = tidy.clone();
    drift[0].mode = 0o775;
    let f = key_permissions(&drift, NOW);
    assert_eq!(f.status, Status::Fail);
    assert!(f.detail.contains("home is 775"));
    assert!(f.next_step.unwrap().contains("owner"));

    let mut readable = tidy.clone();
    readable[2].mode = 0o644;
    assert_eq!(key_permissions(&readable, NOW).status, Status::Warn);

    let mut foreign = tidy.clone();
    foreign[1].owned_by_account = false;
    let denied = key_permissions(&foreign, NOW);
    assert_eq!(denied.status, Status::Fail);
    assert!(denied.next_step.unwrap().contains("ownership"));
    foreign[1].owned_by_root = true;
    assert_eq!(key_permissions(&foreign, NOW).status, Status::Pass);
    foreign[1].mode = 0o777;
    assert_eq!(key_permissions(&foreign, NOW).status, Status::Fail);

    let f = key_permissions(&tidy[..2], NOW);
    assert_eq!(f.status, Status::Unavailable);
    assert_eq!(f.missing.as_deref(), Some("metadata of authorized_keys"));

    // A failure is not hidden behind a missing path.
    assert_eq!(key_permissions(&drift[..2], NOW).status, Status::Fail);
}

#[test]
fn dns_does_not_apply_without_tailscale() {
    let r = evaluate(&good(), NOW);
    assert_eq!(finding(&r, "tailscale.dns").status, Status::NotApplicable);
}

#[test]
fn with_tailscale_the_dns_question_stays_open_or_unavailable() {
    let mut o = good();
    o.ifaces = Ok(from(
        json!([{"interface": "eth0"}, {"interface": "tailscale0"}]),
    ));
    let f = finding(&evaluate(&o, NOW), "tailscale.dns").clone();
    assert_eq!(f.status, Status::Unknown);
    assert!(f.next_step.unwrap().contains("approval"));

    o.net_settings = Err(Miss::Denied);
    assert_eq!(
        finding(&evaluate(&o, NOW), "tailscale.dns").status,
        Status::Unavailable
    );

    // Unseen on interfaces, and services could not be read: not "not
    // applicable", because it might be there.
    let mut o = good();
    o.services = Err(Miss::Denied);
    assert_eq!(
        finding(&evaluate(&o, NOW), "tailscale.dns").status,
        Status::Unavailable
    );
    o.services = Ok(from(json!([{"name": "Tailscale", "type": 2}])));
    assert_eq!(
        finding(&evaluate(&o, NOW), "tailscale.dns").status,
        Status::Unknown
    );
}

#[test]
fn recovery_readiness_is_never_assumed() {
    let f = finding(&evaluate(&good(), NOW), "recovery.readiness").clone();
    assert_eq!(f.status, Status::Unavailable);
    assert!(f.missing.unwrap().contains("tested restore"));
}

#[test]
fn the_report_carries_no_serial_name_or_address() {
    let text = serde_json::to_string(&evaluate(&good(), NOW)).unwrap();
    for secret in ["EXAMPLE0000", "example-nas", "192.0.2.53"] {
        assert!(!text.contains(secret), "{secret} in report");
    }
}

#[test]
fn the_summary_counts_every_finding() {
    let r = evaluate(&good(), NOW);
    let s = &r.summary;
    let total = s.pass + s.warn + s.fail + s.unavailable + s.unknown + s.not_applicable;
    assert_eq!(total, r.findings.len());
}

#[test]
fn status_words_are_the_same_in_json_and_in_tables() {
    for s in Status::ALL {
        assert_eq!(serde_json::to_value(s).unwrap(), json!(s.as_str()));
    }
    for e in [
        Evidence::Observed,
        Evidence::SourceDerived,
        Evidence::CommunityClaim,
    ] {
        assert_eq!(serde_json::to_value(e).unwrap(), json!(e.as_str()));
    }
    for s in [Support::Supported, Support::Unsupported, Support::Unknown] {
        assert_eq!(serde_json::to_value(s).unwrap(), json!(s.as_str()));
    }
}

// ── Against the fake NAS ────────────────────────────────────────────

mod wire {
    use super::*;
    use crate::Credentials;
    use crate::client::UgosClient;
    use crate::test_support::{Mock, Route, Script, SecondKey, lock};

    fn route(suffix: &str, code: i32, data: Value) -> Route {
        Route {
            suffix: format!("/v1/{suffix}"),
            code,
            data,
        }
    }

    fn routes(overview: Value) -> Vec<Route> {
        vec![
            route(
                "sysinfo/machine/common",
                200,
                machine_json("DXP480T Plus", "1.20.0.0142", false),
            ),
            route(
                "kvm/manager/ShowNativeInfo",
                200,
                json!({"cores": 4, "memory": 17_179_869_184_i64}),
            ),
            route("kvm/manager/ShowOverview", 200, overview),
            route(
                "kvm/storage/ShowLocalStorageList",
                200,
                json!({"result": storage_json()}),
            ),
            route(
                "kvm/manager/ShowLocalVirtualMachine",
                200,
                vm_detail("/volume1/@kvm/example-vm/disk1.qcow2"),
            ),
            // Docker is not installed on this fake NAS.
            route("docker/view/GetEngineStatus", 9404, json!({})),
            // And this account may not read the SSH settings.
            route("terminal/get", 1008, json!({})),
            route(
                "network/iface/list",
                200,
                json!({"result": [{"interface": "eth0"}]}),
            ),
            route("network/general/get", 200, json!({"general": {"dns": []}})),
            route(
                "sysinfo/collect/getInfo",
                200,
                json!({"result": [{"name": "SMB"}]}),
            ),
        ]
    }

    #[tokio::test]
    async fn scoped_diagnostics_only_requests_the_unique_owned_detail() {
        let _guard = lock().await;
        let mut overview = overview_json("running");
        overview["vmList"] = Value::Array(
            [
                "foreign",
                "pending",
                "protected",
                "ambiguous",
                "nas-owned",
                "ambiguous",
            ]
            .iter()
            .map(|id| {
                json!({
                    "virName": id, "virDisplayName": "private-display",
                    "status": "running", "storageName": "volume1"
                })
            })
            .collect(),
        );
        let scripted = vec![
            route("kvm/manager/ShowOverview", 200, overview),
            route(
                "kvm/manager/ShowLocalVirtualMachine",
                200,
                vm_detail("/volume1/@kvm/example-vm/disk1.qcow2"),
            ),
        ];
        let mock = Mock::spawn_with(
            Script {
                requires_otp: false,
                first_public_key: crate::test_support::rsa_pem().to_owned(),
                second_public_key: SecondKey::Omit,
                token_id: String::new(),
                expire_once: false,
                advance_clock_to: None,
            },
            scripted,
        );
        let client = UgosClient::connect_for_test(
            mock.base_url(),
            Credentials {
                username: "example".into(),
                password: "example".into(),
                otp: None,
                otp_secret: None,
            },
        )
        .await
        .unwrap();
        let allowed = std::collections::BTreeMap::from([
            ("nas-owned".to_owned(), "dev".to_owned()),
            ("ambiguous".to_owned(), "duplicate".to_owned()),
        ]);
        let report = crate::ops::doctor::scoped_report(&client, NOW, &allowed).await;
        let empty =
            crate::ops::doctor::scoped_report(&client, NOW, &std::collections::BTreeMap::new())
                .await;
        assert!(finding(&empty, "kvm.vm_disks").detail.contains("scope"));
        let hits = mock.ending_with("/kvm/manager/ShowLocalVirtualMachine");
        assert_eq!(hits.len(), 1);
        assert!(
            hits[0]
                .headers
                .lines()
                .next()
                .unwrap()
                .contains("name=nas-owned")
        );
        assert_eq!(report.vms.len(), 1);
        assert_eq!(report.vms[0].id, "dev");
        let rendered = serde_json::to_string(&report).unwrap();
        for private in [
            "nas-owned",
            "private-display",
            "ambiguous",
            "foreign",
            "protected",
            "pending",
        ] {
            assert!(!rendered.contains(private), "{private}");
        }
    }

    #[tokio::test]
    async fn the_report_sends_only_the_listed_reads() {
        check_reads(1).await;
        check_reads(33).await;
    }

    async fn check_reads(count: usize) {
        let mut overview = overview_json("running");
        overview["vmList"] = Value::Array(vec![overview["vmList"][0].clone(); count]);
        let _guard = lock().await;
        let mock = Mock::spawn_with(
            Script {
                requires_otp: false,
                first_public_key: crate::test_support::rsa_pem().to_owned(),
                second_public_key: SecondKey::Omit,
                token_id: String::new(),
                expire_once: false,
                advance_clock_to: None,
            },
            routes(overview),
        );
        let client = UgosClient::connect_for_test(
            mock.base_url(),
            Credentials {
                username: "example".into(),
                password: "example".into(),
                otp: None,
                otp_secret: None,
            },
        )
        .await
        .unwrap();
        let r = report(&client, NOW).await;

        let api: Vec<_> = mock
            .all()
            .into_iter()
            .filter(|h| !h.path.contains("/verify/"))
            .collect();
        assert!(!api.is_empty());
        for hit in &api {
            assert_eq!(hit.method, "GET", "{} {}", hit.method, hit.path);
            assert_eq!(hit.body, Value::Null, "{} carried a body", hit.path);
            let endpoint = hit.path.trim_start_matches("/ugreen/v1/");
            assert!(READS.contains(&endpoint), "unlisted request {}", hit.path);
        }
        let checked = count.min(super::super::MAX_VM_DETAILS);
        assert_eq!(api.len(), READS.len() - 1 + checked);
        assert_eq!(r.vms.len(), checked);
        assert_eq!(r.omitted_vms, count - checked);
        assert_eq!(finding(&r, "firmware.validated").status, Status::Pass);
        assert_eq!(
            finding(&r, "kvm.vm_disks").status,
            if checked < count {
                Status::Unknown
            } else {
                Status::Pass
            }
        );
        let docker = finding(&r, "docker.engine");
        assert_eq!(docker.status, Status::Unavailable);
        assert_eq!(docker.missing.as_deref(), Some("the Docker app"));
        let ssh = finding(&r, "ssh.service");
        assert_eq!(ssh.status, Status::Unavailable);
        assert_eq!(ssh.missing.as_deref(), Some("an administrator account"));
    }
}
