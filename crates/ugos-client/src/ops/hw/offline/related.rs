use super::{failure, fixture, ok, posts, query, refused, trace};
use crate::error::UgosError;
use crate::ops::hw::{
    gpu::{self, GpuMode},
    parse, power, poweroff,
    terminal::{self, TerminalChange},
    ups,
};
use serde_json::json;

#[test]
fn duration_and_list_parsers_reject_partial_or_overflowing_numbers() {
    for bad in ["", "m", "2π", "1.5h", "10m ", "9223372036854775808m"] {
        refused(parse::sleep(bad), "never");
        refused(parse::wait(bad), "battery-low");
    }
    for bad in ["", "1,", "1,,3", "1,9223372036854775808"] {
        refused(parse::numbers(bad), "not a number");
        refused(parse::days(bad), "weekday number");
    }
    assert_eq!(parse::numbers(" -1, 0, 9 ").unwrap(), [-1, 0, 9]);
    assert_eq!(parse::days("daily").unwrap(), [1, 2, 3, 4, 5, 6, 7]);
    let days = parse::days("7, 1,7").unwrap();
    assert_eq!(
        power::switch(&days, "23:59", "close").unwrap().frequency,
        [1, 7]
    );
}

#[test]
fn utc_parser_checks_each_component_and_handles_leap_day_and_pre_epoch() {
    assert_eq!(parse::unix_utc(" 1969-12-31 23:59:59 ").unwrap(), -1);
    assert_eq!(parse::unix_utc("2000-02-29 00:00:00").unwrap(), 951_782_400);
    for bad in [
        "2000-01 00:00:00",
        "2000-01-01 00:00",
        "2000-00-01 00:00:00",
        "2000-01-00 00:00:00",
        "2000-01-32 00:00:00",
        "2000-01-01 00:60:00",
        "2000-01-01 00:00:60",
        "2000-01-01 00:00:00Z",
        "2000-01-01 00:00:00:01",
    ] {
        refused(parse::unix_utc(bad), "YYYY-MM-DD");
    }
}

fn cards() -> crate::test_support::Route {
    ok(
        "hardware/gpu/list",
        json!({"result":[{"gpu_id":"bad","gpu_state":3},{"gpu_id":"id","gpu_name":"device","gpu_mode":1}]}),
    )
}

#[tokio::test]
async fn gpu_gates_block_mode_write_and_reboot() {
    let (server, c) = fixture(vec![cards()]).await;
    assert!(matches!(
        gpu::set_mode(&c, "absent", GpuMode::Nas, true, true).await,
        Err(UgosError::NotFound { kind: "GPU", .. })
    ));
    refused(
        gpu::set_mode(&c, "bad", GpuMode::Nas, true, true).await,
        "abnormal",
    );
    refused(
        gpu::set_mode(&c, "id", GpuMode::Nas, true, true).await,
        "already",
    );
    assert!(matches!(
        gpu::set_mode(&c, "id", GpuMode::Vfio, true, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    trace(&server, &["GET hardware/gpu/list"; 4]);
    refused(
        gpu::set_mode(&c, "device", GpuMode::Vfio, false, true).await,
        "disclaimer",
    );
    assert!(server.all().iter().all(|hit| hit.method != "POST"
        || hit.path.ends_with("/verify/login")
        || hit.path.ends_with("/verify/check")));
}

#[tokio::test]
async fn passthrough_uses_resolved_id_and_agrees_before_mode_and_reboot() {
    let (server, c) = fixture(vec![cards()]).await;
    gpu::set_mode(&c, "device", GpuMode::Vfio, true, true)
        .await
        .unwrap();
    trace(
        &server,
        &[
            "GET hardware/gpu/list",
            "GET hardware/gpu/statement",
            "POST hardware/gpu/statement/agree",
            "POST hardware/gpu/setmode",
            "POST desktop/reboot",
        ],
    );
    assert_eq!(
        posts(&server, "hardware/gpu/statement/agree"),
        [json!([{"gpu_id":"id","mode":2}])]
    );
    assert_eq!(
        posts(&server, "hardware/gpu/setmode"),
        [json!([{"gpu_id":"id","state":2}])]
    );
}

#[tokio::test]
async fn prior_acceptance_skips_agreement_and_failed_mode_skips_reboot() {
    let (server, c) = fixture(vec![
        cards(),
        ok("hardware/gpu/statement", json!({"agree":true})),
        failure("hardware/gpu/setmode"),
    ])
    .await;
    assert!(matches!(
        gpu::set_mode(&c, "id", GpuMode::Vfio, false, true).await,
        Err(UgosError::ParameterError(_))
    ));
    trace(
        &server,
        &[
            "GET hardware/gpu/list",
            "GET hardware/gpu/statement",
            "POST hardware/gpu/setmode",
        ],
    );
}

#[tokio::test]
async fn schedule_requires_running_storage_before_post() {
    let (server, c) = fixture(vec![ok(
        "hardware/power/config",
        json!({"storage_running":false}),
    )])
    .await;
    let entry = power::switch(&[1], "10:00", "close").unwrap();
    refused(power::add_switch(&c, entry).await, "storage service");
    trace(&server, &["GET hardware/power/config"; 2]);
}

#[tokio::test]
async fn schedule_edits_check_positions_duplicates_and_stale_readback() {
    let entry = json!({"frequency":[1],"time":"10:00","action":"close"});
    let (server, c) = fixture(vec![ok(
        "hardware/power/config",
        json!({"storage_running":true,"time_switches":[entry],"enable_scheduled_power":true}),
    )])
    .await;
    for index in [0, 2] {
        refused(power::remove_switch(&c, index).await, "no entry");
    }
    refused(
        power::add_switch(&c, power::switch(&[1], "10:00", "close").unwrap()).await,
        "exists",
    );
    trace(&server, &["GET hardware/power/config"; 3]);
    refused(power::remove_switch(&c, 1).await, "still there");
    refused(
        power::add_switch(&c, power::switch(&[7], "08:00", "open").unwrap()).await,
        "not in",
    );
    let writes = posts(&server, "hardware/power/start");
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0]["time_switches"], json!([]));
    assert_eq!(writes[0]["enable_scheduled_power"], false);
    assert_eq!(writes[1]["power_boot"], true);
    assert_eq!(
        writes[1]["time_switches"],
        json!([entry,{"frequency":[7],"time":"08:00","action":"open"}])
    );
}

#[tokio::test]
async fn terminal_requires_force_and_translates_wire_keys() {
    let (server,c)=fixture(vec![ok("terminal/get",json!({"SshConfig":{"enable":2,"port":22,"encryptLevel":2},"TelnetConfig":{"enable":2,"port":23}}))]).await;
    let change = TerminalChange {
        ssh: Some(true),
        lan_only: Some(true),
        ..Default::default()
    };
    refused(
        terminal::set_terminal(&c, &TerminalChange::default(), true).await,
        "nothing",
    );
    assert!(matches!(
        terminal::set_terminal(&c, &change, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    trace(&server, &["GET terminal/get"]);
    refused(
        terminal::set_terminal(&c, &change, true).await,
        "did not change",
    );
    let writes = posts(&server, "terminal/set");
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0]["sshConfig"]["encryptLevel"], 3);
    assert_eq!(writes[0]["sshConfig"]["enable"], 1);
    assert_eq!(writes[0]["telnetConfig"]["permitLanAccessOnly"], 1);
}

#[tokio::test]
async fn ups_probe_accepts_boolean_or_integer_but_not_string_or_error() {
    let path = "hardware/ups/connection/check";
    for (route, answers) in [
        (ok(path, json!({"result":true})), true),
        (ok(path, json!({"result":1})), true),
        (ok(path, json!({"result":"1"})), false),
        (failure(path), false),
    ] {
        let (server, c) = fixture(vec![route]).await;
        let result = ups::check_master(&c, "127.0.0.1").await;
        if answers {
            result.unwrap();
        } else {
            refused(result, "no NUT server");
        }
        query(&server, path, "ups_master_ip=127.0.0.1");
    }
}

#[tokio::test]
async fn ups_metadata_filters_mibs_but_keeps_firmware_data() {
    let firmware = json!({"version":"test","progress":45,"failure":null});
    let (_server, c) = fixture(vec![
        ok(
            "hardware/ups/snmp/mibs",
            json!({"result":["one",null,1,"two"]}),
        ),
        ok("hardware/ups/firmware/info", firmware.clone()),
    ])
    .await;
    assert_eq!(ups::mibs(&c).await.unwrap(), ["one", "two"]);
    assert_eq!(ups::firmware(&c).await.unwrap(), firmware);
}

#[tokio::test]
async fn poweroff_posts_an_empty_object_once() {
    let (server, c) = fixture(vec![]).await;
    poweroff(&c).await.unwrap();
    trace(&server, &["POST desktop/poweroff"]);
    assert_eq!(posts(&server, "desktop/poweroff"), [json!({})]);
}
