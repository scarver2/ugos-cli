use super::{failure, fixture, ok, posts, query, refused, trace};
use crate::error::UgosError;
use crate::ops::hw::basic::{self, BuzzerChange, ScreenChange};
use serde_json::{Value, json};

#[tokio::test]
async fn invalid_modes_days_and_brightness_never_reach_hardware() {
    let (server, c) = fixture(vec![]).await;
    for mode in [-1, 3] {
        refused(basic::set_cpu(&c, mode).await, "CPU mode");
    }
    for mode in [0, 4] {
        refused(basic::set_fan_mode(&c, mode).await, "fan mode");
    }
    for level in [-1, 101] {
        refused(basic::led_brightness(&c, &[1], level).await, "brightness");
    }
    for days in [vec![], vec![0, 1], vec![7, 8]] {
        refused(basic::led_brightness(&c, &days, 50).await, "weekdays");
    }
    trace(&server, &[]);
}

#[tokio::test]
async fn buzzer_requires_a_supported_change_and_omits_absent_startup() {
    let (server, c) = fixture(vec![ok(
        "hardware/buzzer/config",
        json!({"fan_fault":1,"cache_exception":1}),
    )])
    .await;
    refused(
        basic::set_buzzer(&c, &BuzzerChange::default()).await,
        "nothing",
    );
    refused(
        basic::set_buzzer(
            &c,
            &BuzzerChange {
                system_startup: Some(false),
                ..Default::default()
            },
        )
        .await,
        "no beep",
    );
    assert_eq!(
        basic::set_buzzer(
            &c,
            &BuzzerChange {
                fan_fault: Some(true),
                ..Default::default()
            }
        )
        .await
        .unwrap()
        .system_startup,
        None
    );
    assert_eq!(
        posts(&server, "hardware/buzzer/start"),
        [json!({"fan_fault":1,"cache_exception":1,"system_shutdown":0,"temperature_too_high":0})]
    );
    assert_eq!(basic::buzzer_alarms(&c).await.unwrap(), Value::Null);
}

#[tokio::test]
async fn buzzer_encodes_flags_and_detects_stale_readback() {
    let (server, c) = fixture(vec![
        ok(
            "hardware/buzzer/config",
            json!({"system_startup":1,"cache_exception":1}),
        ),
        ok(
            "hardware/buzzer/testBuzzer",
            json!({"result":["temp","fan"]}),
        ),
    ])
    .await;
    let change = BuzzerChange {
        fan_fault: Some(true),
        cache_exception: Some(false),
        system_startup: Some(false),
        system_shutdown: Some(true),
        temperature_too_high: Some(true),
    };
    refused(basic::set_buzzer(&c, &change).await, "did not change");
    trace(
        &server,
        &[
            "GET hardware/buzzer/config",
            "POST hardware/buzzer/start",
            "GET hardware/buzzer/config",
        ],
    );
    assert_eq!(
        posts(&server, "hardware/buzzer/start"),
        [
            json!({"fan_fault":1,"cache_exception":0,"system_startup":0,"system_shutdown":1,"temperature_too_high":1})
        ]
    );
    assert_eq!(
        basic::buzzer_alarms(&c).await.unwrap(),
        json!(["temp", "fan"])
    );
}

#[tokio::test]
async fn unsupported_cpu_and_custom_fans_are_read_only() {
    let (server, c) = fixture(vec![]).await;
    refused(basic::set_cpu(&c, 1).await, "no CPU");
    refused(basic::set_fan_curve(&c, &[], &[]).await, "no custom");
    trace(
        &server,
        &["GET hardware/cpu/config", "GET hardware/fan/config"],
    );
}

#[tokio::test]
async fn cpu_writes_only_frequency_then_checks_it() {
    let (server, c) = fixture(vec![ok(
        "hardware/cpu/config",
        json!({"isSupport":1,"frequency":2}),
    )])
    .await;
    assert_eq!(basic::set_cpu(&c, 2).await.unwrap().frequency, 2);
    refused(basic::set_cpu(&c, 0).await, "did not change");
    assert_eq!(
        posts(&server, "hardware/cpu/frequency"),
        [json!({"frequency":2}), json!({"frequency":0})]
    );
    assert_eq!(server.ending_with("/hardware/cpu/config").len(), 4);
}

#[tokio::test]
async fn fan_preset_uses_get_and_handles_null_tables() {
    for mode in [1, 3] {
        let (server, c) = fixture(vec![ok(
            "hardware/fan/config",
            json!({"mode":3,"cpu_fan_table":null,"sys_fan_table":null}),
        )])
        .await;
        let result = basic::set_fan_mode(&c, mode).await;
        if mode == 3 {
            let fan = result.unwrap();
            assert!(fan.cpu_fan_table.is_empty() && fan.sys_fan_table.is_empty());
        } else {
            refused(result, "did not change");
        }
        trace(
            &server,
            &["GET hardware/fan/start", "GET hardware/fan/config"],
        );
        query(&server, "hardware/fan/start", &format!("mode={mode}"));
    }
}

#[tokio::test]
async fn custom_tables_are_independent_and_clamped_only_from_55() {
    let (server, c) = fixture(vec![ok(
        "hardware/fan/config",
        json!({"support_custom":true,"mode":4}),
    )])
    .await;
    let mut bad = [100; 17];
    bad[16] = 101;
    refused(basic::set_fan_curve(&c, &[20; 17], &bad).await, "101");
    refused(
        basic::set_fan_curve(&c, &[20; 18], &[40; 17]).await,
        "got 18",
    );
    assert_eq!(
        basic::set_fan_curve(&c, &[20; 17], &[77; 17])
            .await
            .unwrap()
            .mode,
        4
    );
    let table = |duty: i64| {
        (0..=80)
            .step_by(5)
            .map(|t| [t, if t >= 55 { 100 } else { duty }])
            .collect::<Vec<_>>()
    };
    assert_eq!(
        posts(&server, "hardware/fan/setfan"),
        [json!({"mode":4,"sys_fan_table":table(20),"cpu_fan_table":table(77)})]
    );
}

#[tokio::test]
async fn curve_requires_custom_readback_and_valid_table_pairs() {
    let (_server, c) = fixture(vec![ok(
        "hardware/fan/config",
        json!({"support_custom":true,"mode":1}),
    )])
    .await;
    refused(
        basic::set_fan_curve(&c, &[100; 17], &[20; 17]).await,
        "did not switch",
    );
    let (server, c) = fixture(vec![ok(
        "hardware/fan/config",
        json!({"sys_fan_table":[[5]]}),
    )])
    .await;
    assert!(matches!(
        basic::set_fan_curve(&c, &[], &[]).await,
        Err(UgosError::Json(_))
    ));
    trace(&server, &["GET hardware/fan/config"]);
}

#[tokio::test]
async fn memory_compression_needs_boolean_confirmation() {
    for enable in [json!(true), json!(false), json!(1)] {
        let (server, c) = fixture(vec![ok("hardware/zram/config", json!({"enable":enable}))]).await;
        let result = basic::zram_on(&c).await;
        if enable == true {
            result.unwrap();
        } else {
            refused(result, "compression is off");
        }
        trace(
            &server,
            &["POST hardware/zram/start", "GET hardware/zram/config"],
        );
    }
}

#[tokio::test]
async fn stop_requires_force_and_success_before_reboot() {
    let (server, c) = fixture(vec![failure("hardware/zram/stop")]).await;
    assert!(matches!(
        basic::zram_off(&c, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    trace(&server, &[]);
    assert!(matches!(
        basic::zram_off(&c, true).await,
        Err(UgosError::ParameterError(_))
    ));
    trace(&server, &["POST hardware/zram/stop"]);
    let (server, c) = fixture(vec![]).await;
    basic::zram_off(&c, true).await.unwrap();
    trace(&server, &["POST hardware/zram/stop", "POST desktop/reboot"]);
    assert_eq!(posts(&server, "desktop/reboot"), [json!({})]);
}

#[tokio::test]
async fn led_start_preserves_schedule_and_stop_uses_get() {
    let info = json!([{"days":[1,3],"timeConfig":[{"time":[10],"bright":55}]}]);
    for status in [1, 2] {
        let (server, c) = fixture(vec![ok(
            "hardware/led/config",
            json!({"status":status,"info":info}),
        )])
        .await;
        let start = basic::led_on(&c).await;
        let stop = basic::led_off(&c).await;
        if status == 1 {
            assert_eq!(start.unwrap().status, 1);
            refused(stop, "not off");
        } else {
            refused(start, "not on");
            assert_eq!(stop.unwrap().status, 2);
        }
        assert_eq!(posts(&server, "hardware/led/start"), [json!({"info":info})]);
        trace(
            &server,
            &[
                "GET hardware/led/config",
                "POST hardware/led/start",
                "GET hardware/led/config",
                "GET hardware/led/stop",
                "GET hardware/led/config",
            ],
        );
    }
}

#[tokio::test]
async fn brightness_replaces_selected_days_and_prunes_empty_groups() {
    let (server,c)=fixture(vec![ok("hardware/led/config",json!({"info":[{"days":[1,2],"timeConfig":[{"time":[7,8],"bright":30}]},{"days":[7],"timeConfig":null}]}))]).await;
    for bright in [0, 100] {
        let readback = basic::led_brightness(&c, &[1, 7], bright).await.unwrap();
        assert_eq!(readback.info[0].days, [1, 2]);
    }
    let hours: Vec<_> = (0..24).collect();
    assert_eq!(posts(&server,"hardware/led/start"),[0,100].map(|bright|json!({"info":[{"days":[2],"timeConfig":[{"time":[7,8],"bright":30}]},{"days":[1,7],"timeConfig":[{"time":hours,"bright":bright}]}]})));
}

#[tokio::test]
async fn screen_rejects_invalid_values_before_post() {
    let (server, c) = fixture(vec![ok(
        "hardware/ledscreen/wallpaperlist",
        json!({"list":false}),
    )])
    .await;
    for brightness in [24, 101] {
        refused(
            basic::set_screen(
                &c,
                &ScreenChange {
                    brightness: Some(brightness),
                    ..Default::default()
                },
            )
            .await,
            "brightness",
        );
    }
    refused(
        basic::set_screen(
            &c,
            &ScreenChange {
                screen_off_seconds: Some(90),
                ..Default::default()
            },
        )
        .await,
        "until dark",
    );
    refused(
        basic::set_screen(
            &c,
            &ScreenChange {
                wallpaper_path: Some("missing".into()),
                ..Default::default()
            },
        )
        .await,
        "wallpapers",
    );
    assert_eq!(
        posts(&server, "hardware/ledscreen/settings"),
        Vec::<Value>::new()
    );
}

#[tokio::test]
async fn screen_round_trips_unknown_fields_and_compares_whole_object() {
    let path = "hardware/ledscreen/settings";
    let data = json!({"vendor":{"x":9},"brightness":25,"screen_off_seconds":0,"wallpaper_path":"sky","language_key":"fr"});
    let (server, c) = fixture(vec![
        ok(path, data.clone()),
        ok(
            "hardware/ledscreen/wallpaperlist",
            json!({"list":[null,2,"sky"]}),
        ),
    ])
    .await;
    let change = ScreenChange {
        brightness: Some(25),
        screen_off_seconds: Some(0),
        wallpaper_path: Some("sky".into()),
        language_key: Some("fr".into()),
    };
    assert_eq!(
        basic::set_screen(&c, &change).await.unwrap()["vendor"],
        json!({"x":9})
    );
    let changed = ScreenChange {
        brightness: Some(100),
        screen_off_seconds: Some(300),
        language_key: Some("de".into()),
        ..Default::default()
    };
    refused(basic::set_screen(&c, &changed).await, "display settings");
    assert_eq!(
        posts(&server, path),
        [
            data,
            json!({"vendor":{"x":9},"brightness":100,"screen_off_seconds":300,"wallpaper_path":"sky","language_key":"de"})
        ]
    );
}
