//! Exercise the parsed system commands against a scripted loopback HTTPS peer.
//! Like the certificate rotation fixture, this needs Python 3 and OpenSSL.
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use crate::cli::{
    Cli,
    OutputFormat::{self, Json, Table},
};
use anyhow::Result;
use clap::Parser;
use serde_json::{Value, json};
use ugos_client::{Credentials, Session, TlsPolicy, UgosClient};

// An integer reply denotes a UGOS error code. Check the entire request trace,
// including absence of writes after refusals, even when the command fails.
async fn check(
    command: &str,
    fmt: OutputFormat,
    steps: &[(&str, Value)],
    expected: Result<&str, &str>,
) -> Result<Vec<Value>> {
    // Use underscores for spaces within timestamp arguments.
    let cli = Cli::try_parse_from(
        std::iter::once(String::from("ugos")).chain(
            command
                .split_ascii_whitespace()
                .map(|arg| arg.replace('_', " ")),
        ),
    )?;
    let replies: Vec<_> = steps.iter().map(|(_, v)| v).collect();
    let mut peer = Command::new("python3")
        .args(["-I", "-c", include_str!("loopback.py")])
        .arg(serde_json::to_string(&replies)?)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut lines = BufReader::new(
        peer.stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("missing stdout"))?,
    )
    .lines();
    let port = lines.next().transpose()?;
    let Some(port) = port else {
        anyhow::bail!("loopback fixture failed: {}", peer.wait()?);
    };
    let client = UgosClient::from_session(
        "127.0.0.1",
        port.parse()?,
        Credentials {
            username: String::new(),
            password: String::new(),
            otp: None,
            otp_secret: None,
        },
        Session {
            token: String::new(),
            public_key: String::new(),
        },
        &TlsPolicy::Insecure,
    )?;
    let mut out = Vec::new();
    let result = crate::commands::run(&client, &cli.command, fmt, &mut out).await;
    drop(peer.stdin.take());
    let trace = lines.next().transpose()?;
    assert!(peer.wait()?.success());
    let hits: Vec<(String, Value)> = serde_json::from_str(&trace.unwrap_or_default())?;
    assert_eq!(
        hits.iter()
            .map(|(route, _)| route.as_str())
            .collect::<Vec<_>>(),
        steps.iter().map(|(route, _)| *route).collect::<Vec<_>>(),
        "{command}: {result:?}"
    );
    let text = String::from_utf8(out)?;
    match expected {
        Ok(marker) => {
            result?;
            assert!(
                text.contains(marker),
                "{command}: {text:?} missing {marker}"
            );
        }
        Err(marker) => {
            assert!(text.is_empty(), "{command}: {text}");
            let error = result
                .err()
                .ok_or_else(|| anyhow::anyhow!("{command} unexpectedly succeeded"))?;
            assert!(
                error.to_string().contains(marker),
                "{command}: {error} missing {marker}"
            );
        }
    }
    Ok(hits.into_iter().map(|(_, body)| body).collect())
}

#[tokio::test]
async fn local_refusals_do_not_contact_the_peer() -> Result<()> {
    for (cmd, reason) in [
        ("system reboot", "--force"),
        ("system poweroff", "--force"),
        ("backup reset-network", "--force"),
        ("backup reset-factory", "--force"),
        ("update config --unit days", "--every"),
        ("index pause --hours 3", "1, 2 or 5"),
        ("index regenerate", "name the ranges"),
        ("hw screen set", "nothing to change"),
        ("hw fan curve --sys 20,bad --cpu 20", "not a number"),
        ("hw led brightness --days x --percent 25", "not a number"),
        ("hw zram off", "--force"),
        ("terminal set", "nothing to change"),
        ("system hostname bad.name", "letters"),
        ("time server rm pool.ntp.org", "default"),
        ("time set --manual-utc invalid", "YYYY-MM-DD"),
        ("logcenter archive add wrong.txt", ".ulog"),
        ("logcenter clear", "give --all"),
        ("logcenter clear --older-than-days 0", "give --all"),
        ("logcenter clear --older-than-days 1", "--force"),
        ("logcenter clear --all", "--force"),
        ("logcenter clear --before yesterday", "YYYY-MM-DD"),
    ] {
        let _ = check(cmd, Table, &[], Err(reason)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn firmware_combines_status_and_version_or_propagates_failure() -> Result<()> {
    for (flag, expected) in [
        (json!({"has_version":true}), Ok("\"newer_exists\": true")),
        (json!(571), Err("571")),
    ] {
        let _ = check(
            "update status",
            Json,
            &[
                ("GET firmware/status", json!({"current_version":"v1"})),
                ("GET firmware/version/is_new", flag),
            ],
            expected,
        )
        .await?;
    }
    let _ = check(
        "update progress",
        Json,
        &[("GET firmware/manual/status", json!({"process":43}))],
        Ok("43"),
    )
    .await?;
    let _ = check(
        "update clean",
        Table,
        &[("GET firmware/status/clean", json!({}))],
        Ok("stored failure is cleared"),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn firmware_preflight_refuses_install_and_unsafe_configuration() -> Result<()> {
    for (status, reason) in [
        (json!({"running":true}), "running already"),
        (json!({"current_stat":1}), "no update"),
        (json!({"current_stat":2}), "--force"),
    ] {
        let _ = check(
            "update install",
            Table,
            &[("GET firmware/status", status)],
            Err(reason),
        )
        .await?;
    }
    for (cmd, reason) in [
        ("update config --auto any", "--force"),
        ("update config --every 73 --unit hours", "1 to 72"),
    ] {
        let _ = check(
            cmd,
            Table,
            &[("GET firmware/config", json!({}))],
            Err(reason),
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn firmware_interval_is_encoded_and_read_back() -> Result<()> {
    let config = json!({"auto_update":0,"custom_interval_time":true,"interval_time":17,"unit":2});
    let bodies = check(
        "update config --auto notify --every 17 --unit days",
        Json,
        &[
            ("GET firmware/config", json!({})),
            ("POST firmware/config", json!({})),
            ("GET firmware/config", config.clone()),
        ],
        Ok("17"),
    )
    .await?;
    assert_eq!(bodies[1], config);
    Ok(())
}

#[tokio::test]
async fn backup_distinguishes_idle_from_failure_and_displays_reset_addresses() -> Result<()> {
    for (code, expected) in [(1109, Ok("null")), (571, Err("571"))] {
        let _ = check(
            "backup progress --restore",
            Json,
            &[("GET backup_restore/progress?type=1", json!(code))],
            expected,
        )
        .await?;
    }
    let _ = check(
        "backup reset-network --force",
        Table,
        &[(
            "GET backup_restore/network/reset",
            json!({"result":[{"ipaddr":"192.0.2.1"},{"ipaddr":"192.0.2.2"}]}),
        )],
        Ok("192.0.2.1, 192.0.2.2"),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn cpu_and_fan_presets_send_numeric_modes_and_check_readback() -> Result<()> {
    for (name, code) in [("high", 0), ("balanced", 1), ("save", 2)] {
        let bodies = check(
            &format!("hw cpu set {name}"),
            Json,
            &[
                ("GET hardware/cpu/config", json!({"isSupport":1})),
                ("POST hardware/cpu/frequency", json!({})),
                ("GET hardware/cpu/config", json!({"frequency":code})),
            ],
            Ok("frequency"),
        )
        .await?;
        assert_eq!(bodies[1], json!({"frequency":code}));
    }
    for (name, code) in [("quiet", 1), ("auto", 2), ("full", 3)] {
        let _ = check(
            &format!("hw fan set {name}"),
            Json,
            &[
                (&format!("GET hardware/fan/start?mode={code}"), json!({})),
                ("GET hardware/fan/config", json!({"mode":code})),
            ],
            Ok("mode"),
        )
        .await?;
    }
    let _ = check(
        "hw fan set full",
        Table,
        &[
            ("GET hardware/fan/start?mode=3", json!({})),
            ("GET hardware/fan/config", json!({"mode":1})),
        ],
        Err("did not change"),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn hardware_views_and_model_specific_refusals() -> Result<()> {
    for (cmd, route, data, expected) in [
        (
            "hw buzzer show",
            "buzzer/config",
            json!({"fan_fault":1}),
            Ok("fan_fault"),
        ),
        (
            "hw buzzer alarms",
            "buzzer/testBuzzer",
            json!({"result":["hot"]}),
            Ok("hot"),
        ),
        (
            "hw buzzer set --startup on",
            "buzzer/config",
            json!({}),
            Err("no beep"),
        ),
        (
            "hw cpu show",
            "cpu/config",
            json!({"frequency":1}),
            Ok("frequency"),
        ),
        (
            "hw cpu set high",
            "cpu/config",
            json!({}),
            Err("no CPU mode"),
        ),
        ("hw fan show", "fan/config", json!({"mode":2}), Ok("mode")),
        (
            "hw led show",
            "led/config",
            json!({"model":"test-led"}),
            Ok("test-led"),
        ),
        (
            "hw screen show",
            "ledscreen/settings",
            json!({"brightness":65}),
            Ok("65"),
        ),
        (
            "hw screen wallpapers",
            "ledscreen/wallpaperlist",
            json!({"list":["mercury",null]}),
            Ok("mercury"),
        ),
        (
            "hw screen set --brightness 24",
            "ledscreen/settings",
            json!({}),
            Err("25 to 100"),
        ),
        (
            "hw zram show",
            "zram/config",
            json!({"enable":true}),
            Ok("compression is on"),
        ),
        (
            "hw gpu list",
            "gpu/list",
            json!({"result":[{"gpu_name":"fixture"}]}),
            Ok("fixture"),
        ),
        (
            "hw gpu mode fixture nas",
            "gpu/list",
            json!({"result":[{"gpu_name":"fixture","gpu_mode":2}]}),
            Err("--force"),
        ),
        (
            "hw gpu mode fixture vfio",
            "gpu/list",
            json!({"result":[{"gpu_name":"fixture","gpu_state":3}]}),
            Err("abnormal"),
        ),
    ] {
        let _ = check(
            cmd,
            Json,
            &[(&format!("GET hardware/{route}"), data)],
            expected,
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn clock_and_language_views_project_server_data() -> Result<()> {
    let time =
        json!({"timezone":"UTC","zoneList":[{"nameInTZDB":"Europe/Berlin","uistring":"Berlin"}]});
    for (cmd, route, data, marker) in [
        ("time show", "time/config", time.clone(), "UTC"),
        ("time zones", "time/config", time, "Europe/Berlin"),
        (
            "time server list",
            "time/server",
            json!({"result":["one.invalid","two.invalid"]}),
            "one.invalid",
        ),
        (
            "lang list",
            "language/list",
            json!({"result":[{"key":"fr","name":"French"}]}),
            "French",
        ),
        ("lang show", "language/global", json!({"result":"fr"}), "fr"),
        (
            "system hostname",
            "sysinfo/machine/common",
            json!({"common":{"nas_name":"lab-box"}}),
            "lab-box",
        ),
    ] {
        for fmt in [Table, Json] {
            let _ = check(
                cmd,
                fmt,
                &[(&format!("GET {route}"), data.clone())],
                Ok(marker),
            )
            .await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn clock_rejects_unknown_values_and_missing_hostnames() -> Result<()> {
    for (cmd, route, reason) in [
        (
            "time set --timezone Bogus",
            "time/config",
            "not a time zone",
        ),
        ("lang set bad", "language/list", "not a language"),
        ("system hostname", "sysinfo/machine/common", "no name"),
        ("time server rm absent", "time/server", "not in the list"),
    ] {
        let _ = check(
            cmd,
            Table,
            &[(&format!("GET {route}"), json!({}))],
            Err(reason),
        )
        .await?;
    }
    let _ = check(
        "time set --server absent",
        Table,
        &[
            ("GET time/config", json!({})),
            ("GET time/server", json!({"result":[]})),
        ],
        Err("not in the list"),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn finder_preserves_untouched_switch_and_hostname_checks_readback() -> Result<()> {
    let next = json!({"improvement_enable":1,"web_find":0});
    let bodies = check(
        "system finder --web-find off",
        Json,
        &[
            (
                "GET sysinfo/finder/get",
                json!({"improvement_enable":1,"web_find":1}),
            ),
            ("POST sysinfo/finder/set", json!({})),
            ("GET sysinfo/finder/get", next.clone()),
        ],
        Ok("web_find"),
    )
    .await?;
    assert_eq!(bodies[1], next);
    let bodies = check(
        "system hostname lab-box",
        Table,
        &[
            ("POST sysinfo/machine/hostname", json!({})),
            (
                "GET sysinfo/machine/common",
                json!({"common":{"nas_name":"lab-box"}}),
            ),
        ],
        Ok("lab-box"),
    )
    .await?;
    assert_eq!(bodies[0], json!({"hostname":"lab-box"}));
    Ok(())
}

#[tokio::test]
async fn terminal_normalizes_encryption_and_refuses_opening_services() -> Result<()> {
    let current = json!({"SshConfig":{"port":22,"enable":2,"encryptLevel":2},"TelnetConfig":{"port":23,"enable":2}});
    for (cmd, expected) in [
        ("terminal show", Ok("\"encryptLevel\": 3")),
        (
            "terminal set --ssh on --sftp on --lan-only on",
            Err("--force"),
        ),
        ("terminal set --telnet on", Err("--force")),
        ("terminal set --ssh-encryption 2", Err("encryption level")),
    ] {
        let _ = check(
            cmd,
            Json,
            &[("GET terminal/get", current.clone())],
            expected,
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn log_views_select_transfer_and_paginate_records() -> Result<()> {
    for (cmd, route, data, marker) in [
        (
            "modules --transfer",
            "usersandmodules?visualizer=false&log_type=1",
            json!({"users":["fixture-user"]}),
            "fixture-user",
        ),
        (
            "archive show",
            "archive/config",
            json!({"path":"/archive"}),
            "/archive",
        ),
        (
            "archive records --page 3",
            "archive/record?page=3&size=20",
            json!({"list":[{"output_path":"test.ulog"}]}),
            "test.ulog",
        ),
        (
            "archive files",
            "archive/visualizer/files",
            json!({"result":null}),
            "[]",
        ),
        (
            "notify show",
            "notify/config",
            json!({"keywords":["alert"]}),
            "alert",
        ),
        (
            "notify records --page 4",
            "notify/record?page=4&size=20",
            json!({"list":[{"log_content":"fixture-event"}]}),
            "fixture-event",
        ),
        (
            "filemgr show",
            "filemgr/config",
            json!({"status":false}),
            "logged: no",
        ),
    ] {
        let _ = check(
            &format!("logcenter {cmd}"),
            Json,
            &[(&format!("GET log/{route}"), data)],
            Ok(marker),
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn viewer_actions_distinguish_add_open_and_remove() -> Result<()> {
    let bodies = check(
        "logcenter archive add fixture.ulog",
        Table,
        &[("POST log/archive/visualizer/files", json!({"result":true}))],
        Ok("Added fixture.ulog"),
    )
    .await?;
    assert_eq!(bodies[0], json!({"files":["fixture.ulog"]}));
    let _ = check(
        "logcenter archive open 17",
        Table,
        &[("POST log/archive/visualizer/open?archive_id=17", json!({}))],
        Ok("Archive 17 is the active"),
    )
    .await?;
    let _ = check(
        "logcenter archive remove 23",
        Table,
        &[(
            "DELETE log/archive/visualizer/files?archive_id=23",
            json!({}),
        )],
        Ok("Archive 23 is removed"),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn log_settings_validate_filters_and_verify_changes() -> Result<()> {
    let _ = check(
        "logcenter archive set --enable on --months 3 --path /archive",
        Table,
        &[("GET log/archive/config", json!({}))],
        Err("--force"),
    )
    .await?;
    let _ = check(
        "logcenter notify set --enable on",
        Table,
        &[("GET log/notify/config", json!({}))],
        Err("at least one filter"),
    )
    .await?;
    for (status, expected) in [(true, Ok("logged: yes")), (false, Err("did not change"))] {
        let bodies = check(
            "logcenter filemgr set on",
            Table,
            &[
                ("POST log/filemgr/config", json!({})),
                ("GET log/filemgr/config", json!({"status":status})),
            ],
            expected,
        )
        .await?;
        assert_eq!(bodies[0], json!({"status":true}));
    }
    let _ = check(
        "logcenter clear --transfer --all --force",
        Table,
        &[("DELETE log/delete?log_type=1", json!({}))],
        Ok("log is cleared"),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn index_regeneration_preserves_range_ids_and_missing_only() -> Result<()> {
    let bodies = check(
        "index regenerate --range 4,9 --missing-only",
        Json,
        &[
            ("POST /ugreen/api/ugreen.thumb/regenerate", json!({})),
            (
                "GET /ugreen/api/ugreen.thumb/getThumbStatus",
                json!({"progress":42}),
            ),
        ],
        Ok("42"),
    )
    .await?;
    assert_eq!(
        bodies[0],
        json!({"app_id":"com.ugreen.ctlmgr","regen_all":false,"only_for_missing":true,"ids":[4,9]})
    );
    Ok(())
}
#[tokio::test]
async fn time_arguments_become_utc_seconds_and_certificate_errors_need_confirmation() -> Result<()>
{
    let _ = check(
        "time set --manual-utc 1970-01-02_00:00:01",
        Table,
        &[
            ("GET time/config", json!({})),
            ("GET time/config", json!({})),
            ("GET time/verify/cloud/certificate?time=86401", json!(571)),
        ],
        Err("--force"),
    )
    .await?;
    let _ = check(
        "logcenter clear --before 1970-01-02_00:00:01 --force",
        Table,
        &[("DELETE log/delete?log_type=&to_time=86401", json!({}))],
        Ok("log is cleared"),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn server_and_language_changes_render_the_refreshed_values() -> Result<()> {
    let bodies = check(
        "time server add clock.invalid",
        Table,
        &[
            ("GET time/server", json!({})),
            ("POST time/server", json!({})),
            (
                "GET time/server",
                json!({"result":["clock.invalid","other.invalid"]}),
            ),
        ],
        Ok("clock.invalid\nother.invalid\n"),
    )
    .await?;
    assert_eq!(bodies[1], json!({"time_server":"clock.invalid"}));
    let bodies = check(
        "lang set auto",
        Table,
        &[
            ("POST language/global", json!({})),
            ("GET language/global", json!({"result":"en-US"})),
        ],
        Ok("default language is en-US"),
    )
    .await?;
    assert_eq!(bodies[0], json!({"language":"auto"}));
    Ok(())
}

#[tokio::test]
async fn screen_and_buzzer_changes_keep_unrelated_settings() -> Result<()> {
    let screen = json!({"brightness":50,"screen_off_seconds":30,"language_key":"fr","untouched":1});
    let bodies = check(
        "hw screen set --brightness 50 --off-after 30 --language fr",
        Json,
        &[
            ("GET hardware/ledscreen/settings", json!({"untouched":1})),
            ("POST hardware/ledscreen/settings", json!({})),
            ("GET hardware/ledscreen/settings", screen.clone()),
        ],
        Ok("untouched"),
    )
    .await?;
    assert_eq!(bodies[1], screen);
    let buzzer =
        json!({"fan_fault":1,"system_shutdown":0,"temperature_too_high":1,"cache_exception":1});
    let bodies = check(
        "hw buzzer set --fan-fault on --shutdown off --too-hot on",
        Json,
        &[
            (
                "GET hardware/buzzer/config",
                json!({"cache_exception":1,"system_shutdown":1}),
            ),
            ("POST hardware/buzzer/start", json!({})),
            ("GET hardware/buzzer/config", buzzer.clone()),
        ],
        Ok("cache_exception"),
    )
    .await?;
    assert_eq!(bodies[1], buzzer);
    Ok(())
}

#[tokio::test]
async fn archive_and_notification_policies_encode_filters() -> Result<()> {
    let notify = json!({"status":true,"keywords":["fixture"],"levels":["warning","critical"],"modules":["login"],"operators":["operator1"]});
    let bodies=check("logcenter notify set --enable on --keyword fixture --level warning --level critical --module login --operator operator1",Json,&[("GET log/notify/config",json!({})),("POST log/notify/config",json!({})),("GET log/notify/config",notify.clone())],Ok("critical")).await?;
    assert_eq!(bodies[1], notify);
    let archive =
        json!({"status":true,"data_bytes":500,"num":1_000_000,"remain_time":3,"path":"/archive"});
    let bodies=check("logcenter archive set --enable on --mb 500 --entries 1000000 --months 3 --path /archive --force",Json,&[("GET log/archive/config",json!({})),("POST log/archive/config",json!({})),("GET log/archive/config",archive.clone())],Ok("/archive")).await?;
    assert_eq!(bodies[1], archive);
    Ok(())
}

#[tokio::test]
async fn backup_and_system_views_follow_their_secondary_queries() -> Result<()> {
    let _ = check(
        "backup info",
        Json,
        &[
            (
                "GET backup_restore/backup/info?enable=0",
                json!({"serverName":"backup-lab"}),
            ),
            ("GET backup_restore/status", json!({"result":1})),
        ],
        Ok("backup-lab"),
    )
    .await?;
    let _ = check(
        "backup services",
        Json,
        &[(
            "GET backup_restore/services/list",
            json!({"core":{"network":{"service_name":"fixture-service"}}}),
        )],
        Ok("fixture-service"),
    )
    .await?;
    let _ = check(
        "system about",
        Json,
        &[
            (
                "GET sysinfo/machine/common",
                json!({"common":{"nas_name":"lab-host"}}),
            ),
            ("GET sysinfo/machine/repair/status", json!({})),
        ],
        Ok("lab-host"),
    )
    .await?;
    let _ = check(
        "system ports",
        Json,
        &[(
            "GET sysinfo/collect/getInfo",
            json!({"result":[{"name":"fixture-app","ports":"1234"}]}),
        )],
        Ok("fixture-app"),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn index_pause_converts_hours_and_resume_requests_generation() -> Result<()> {
    for (cmd, target, body) in [
        (
            "index pause --hours 5",
            3,
            json!({"target_status":3,"count_down_time":18000}),
        ),
        ("index resume", 1, json!({"target_status":1})),
    ] {
        let bodies = check(
            cmd,
            Json,
            &[
                ("POST /ugreen/api/ugreen.thumb/setThumbStatus", json!({})),
                (
                    "GET /ugreen/api/ugreen.thumb/getThumbStatus",
                    json!({"status":target}),
                ),
            ],
            Ok("status"),
        )
        .await?;
        assert_eq!(bodies[0], body);
    }
    Ok(())
}
