use crate::client::loopback::{
    Scratch, Test, field, file as file_part, get, post, setup, upload as multipart,
};
use crate::error::UgosError::{Api, Io, Json, NeedsForce, Refused};
use crate::ops::update::firmware::{
    self, CHUNK, ConfigChange,
    Interval::{Default, Every},
};
use crate::types::update::FirmwareStatus;
use serde_json::json;
use std::fs;
use std::sync::Mutex;

const STATUS: &str = "v1/firmware/status";
const CONFIG: &str = "v1/firmware/config";
const INSTALL: &str = "v1/firmware/install";

#[tokio::test]
async fn version_status_and_manual_progress_decode_wire_fields() -> Test {
    let (c, s) = setup(vec![
        get(
            STATUS,
            json!({"current_version":"old","current_stat":2,"remote_base":{
            "versionName":"new","versionType":1,"beta":true,"byteSize":5_000_000_000_u64,
            "modelName":"fixture","pubtime":1_700_000_000_000_i64,"desc":"changes"}}),
        ),
        get(
            "v1/firmware/version/is_new",
            json!({"has_version":true,"current_version":7,"publish_version":8}),
        ),
        get(
            "v1/firmware/manual/status",
            json!({"current_stage":"install","process":-1,"error_code":17}),
        ),
        get(STATUS, json!({"remote_base":null})),
        get(STATUS, json!({"running":"yes"})),
    ])
    .await?;
    let status = firmware::status(&c).await?;
    assert_eq!(status.current_version, "old");
    let remote = status.remote_base.ok_or("missing remote build")?;
    assert_eq!(
        (remote.version.as_str(), remote.version_type, remote.beta),
        ("new", 1, true)
    );
    assert_eq!(
        (remote.bytes, remote.pubtime),
        (5_000_000_000, 1_700_000_000_000)
    );
    assert_eq!(
        (remote.model.as_str(), remote.desc.as_str()),
        ("fixture", "changes")
    );
    let flag = firmware::is_new(&c).await?;
    assert_eq!(
        (flag.has_version, flag.current_version, flag.publish_version),
        (true, 7, 8)
    );
    let manual = firmware::manual_status(&c).await?;
    assert_eq!(
        (
            manual.current_stage.as_str(),
            manual.process,
            manual.error_code
        ),
        ("install", -1, 17)
    );
    assert_eq!(firmware::status(&c).await?, FirmwareStatus::default());
    assert!(matches!(firmware::status(&c).await, Err(Json(_))));
    s.finish().await
}

#[tokio::test]
async fn invalid_settings_and_unconfirmed_escalation_stop_after_read() -> Test {
    for (auto, value, unit, reason) in [
        (-1, 1, 1, "auto-update"),
        (3, 1, 1, "auto-update"),
        (0, 0, 1, "interval"),
        (0, 73, 1, "interval"),
        (0, 1, 0, "unit"),
        (0, 1, 4, "unit"),
    ] {
        let (c, s) = setup(vec![get(CONFIG, json!({}))]).await?;
        let change = ConfigChange {
            auto_update: Some(auto),
            interval: Some(Every { value, unit }),
        };
        assert!(
            matches!(firmware::set_config(&c,&change,true).await, Err(Refused(m)) if m.contains(reason))
        );
        s.finish().await?;
    }
    for (before, after) in [(0, 1), (1, 2), (0, 2)] {
        let (c, s) = setup(vec![get(CONFIG, json!({"auto_update":before}))]).await?;
        let change = ConfigChange {
            auto_update: Some(after),
            interval: None,
        };
        assert!(matches!(
            firmware::set_config(&c, &change, false).await,
            Err(NeedsForce(_))
        ));
        s.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn config_merges_preserves_normalizes_and_reads_back() -> Test {
    for (auto, interval, force, expected) in [
        (
            Some(2),
            Some(Every { value: 72, unit: 3 }),
            true,
            (2, true, 72, 3),
        ),
        (
            None,
            Some(Every { value: 1, unit: 1 }),
            false,
            (1, true, 1, 1),
        ),
        (Some(0), None, false, (0, true, 9, 1)),
        (Some(1), Some(Default), false, (1, false, 9, 1)),
    ] {
        let (mode, custom, time, unit) = expected;
        let mut body = json!({"auto_update":mode,"custom_interval_time":custom,"interval_time":time,"unit":unit});
        let write = post(CONFIG, body.clone());
        body["pre_check_time"] = json!(56);
        let (c,s)=setup(vec![get(CONFIG,json!({"auto_update":1,"custom_interval_time":true,"interval_time":9,"unit":0,"pre_check_time":55})),write,get(CONFIG,body)]).await?;
        let result = firmware::set_config(
            &c,
            &ConfigChange {
                auto_update: auto,
                interval,
            },
            force,
        )
        .await?;
        assert_eq!(
            (
                result.auto_update,
                result.custom_interval_time,
                result.interval_time,
                result.unit
            ),
            expected
        );
        assert_eq!(result.pre_check_time, 56);
        s.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn config_requires_acknowledgement_and_matching_mode_and_custom_flag() -> Test {
    let change = ConfigChange {
        auto_update: Some(1),
        interval: Some(Every { value: 2, unit: 2 }),
    };
    let body = json!({"auto_update":1,"custom_interval_time":true,"interval_time":2,"unit":2});
    for reply in [
        json!({"auto_update":1}),
        json!({"custom_interval_time":true}),
    ] {
        let (c, s) = setup(vec![
            get(CONFIG, json!({})),
            post(CONFIG, body.clone()),
            get(CONFIG, reply),
        ])
        .await?;
        assert!(
            matches!(firmware::set_config(&c,&change,true).await, Err(Refused(m)) if m.contains("did not change"))
        );
        s.finish().await?;
    }
    let (c, s) = setup(vec![get(CONFIG, json!({})), post(CONFIG, body).fail(777)]).await?;
    assert!(matches!(
        firmware::set_config(&c, &change, true).await,
        Err(Api { code: 777, .. })
    ));
    s.finish().await
}

#[tokio::test]
async fn install_checks_running_and_ready_before_confirmation() -> Test {
    for (data, reason) in [
        (json!({"running":true,"current_stat":2}), "running"),
        (json!({"current_stat":1}), "no update"),
        (json!({}), "no update"),
    ] {
        let (c, s) = setup(vec![get(STATUS, data)]).await?;
        assert!(matches!(firmware::install(&c,true).await, Err(Refused(m)) if m.contains(reason)));
        s.finish().await?;
    }
    for (remote, version) in [
        (json!(null), "the update"),
        (json!({"versionName":"v42"}), "v42"),
    ] {
        let (c, s) = setup(vec![get(
            STATUS,
            json!({"current_stat":2,"remote_base":remote}),
        )])
        .await?;
        assert!(
            matches!(firmware::install(&c,false).await, Err(NeedsForce(m)) if m.contains(version)&& m.contains("restarts"))
        );
        s.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn install_maps_specific_errors_and_never_polls_after_failure() -> Test {
    for code in [1509, 9000, 9001, 1505, 777] {
        let (c, s) = setup(vec![
            get(STATUS, json!({"current_stat":2})),
            post(INSTALL, json!({})).fail(code),
        ])
        .await?;
        let result = firmware::install(&c, true).await;
        match code {
            1509 => assert!(matches!(result, Err(Refused(m)) if m.contains("public key"))),
            777 => assert!(matches!(result, Err(Api{code:777,msg}) if msg=="fixture error")),
            _ => assert!(matches!(result, Err(Refused(m)) if m == "UGOS refused: fixture error")),
        }
        s.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn install_returns_second_status_or_its_error_then_clean_uses_get() -> Test {
    for fail in [false, true] {
        let after = get(
            STATUS,
            json!({"running":true,"current_stage":"download","process":38}),
        );
        let (c, s) = setup(vec![
            get(STATUS, json!({"current_stat":2})),
            post(INSTALL, json!({})),
            if fail { after.fail(1509) } else { after },
            get("v1/firmware/status/clean", json!({})),
        ])
        .await?;
        let result = firmware::install(&c, true).await;
        if fail {
            assert!(matches!(result, Err(Api { code: 1509, .. })));
        } else {
            let state = result?;
            assert!(state.running);
            assert_eq!(
                (state.current_stage.as_str(), state.process),
                ("download", 38)
            );
        }
        firmware::clean(&c).await?;
        s.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn signing_key_checks_extension_readability_content_and_consent() -> Test {
    let dir = Scratch::new()?;
    let file = dir.0.join("fixture.pub");
    let (c, s) = setup(vec![]).await?;
    assert!(matches!(
        firmware::import_key(&c, &file.with_extension("pem"), true).await,
        Err(Refused(_))
    ));
    assert!(matches!(
        firmware::import_key(&c, &file, true).await,
        Err(Io { .. })
    ));
    fs::write(&file, " \n")?;
    assert!(matches!(
        firmware::import_key(&c, &file, true).await,
        Err(Refused(_))
    ));
    fs::write(&file, "synthetic text\n")?;
    assert!(matches!(
        firmware::import_key(&c, &file, false).await,
        Err(NeedsForce(_))
    ));
    s.finish().await?;
    let send = || {
        post(
            "v1/firmware/pubkey/import",
            json!({"data":"synthetic text\n","pkgName":"import"}),
        )
    };
    let (c, s) = setup(vec![send(), send().fail(1509)]).await?;
    firmware::import_key(&c, &file, true).await?;
    assert!(matches!(
        firmware::import_key(&c, &file, true).await,
        Err(Api { code: 1509, .. })
    ));
    s.finish().await
}

#[tokio::test]
async fn invalid_or_unconfirmed_images_send_nothing_and_report_no_progress() -> Test {
    let dir = Scratch::new()?;
    let file = dir.0.join("fixture.img");
    let (c, s) = setup(vec![]).await?;
    let progress = |_, _| unreachable!();
    assert!(matches!(
        firmware::upload(&c, &file, true, &progress).await,
        Err(Io { .. })
    ));
    fs::write(&file, [])?;
    assert!(matches!(
        firmware::upload(&c, &file, true, &progress).await,
        Err(Refused(_))
    ));
    fs::write(&file, [42])?;
    assert!(matches!(
        firmware::upload(&c, &file, false, &progress).await,
        Err(NeedsForce(_))
    ));
    for name in ["a.IMG", "a.img.tmp", ".img", "image"] {
        assert!(matches!(firmware::check_image(name, 1), Err(Refused(_))));
    }
    s.finish().await
}

#[tokio::test]
async fn manual_chunks_share_whole_file_digest_and_only_acknowledged_parts_advance() -> Test {
    let dir = Scratch::new()?;
    let file = dir.0.join("fixture.img");
    assert_eq!(CHUNK, 10 * 1024 * 1024);
    let mut data = vec![b'x'; CHUNK];
    data.extend_from_slice(b"\0end");
    fs::write(&file, &data)?;
    let part = |index: usize| {
        multipart(
            "v1/firmware/manual",
            vec![
                file_part(
                    "fixture.img",
                    [&data[..CHUNK], &data[CHUNK..]][index].to_vec(),
                ),
                field("chunks", "2"),
                field("chunk", &index.to_string()),
                field("md5", "0a3a07a64b3aebc19d369740448513ac"),
            ],
        )
    };
    for fail in [Some(0), Some(1), None] {
        let steps = match fail {
            Some(0) => vec![part(0).fail(1509)],
            Some(_) => vec![part(0), part(1).fail(9001)],
            None => vec![part(0), part(1)],
        };
        let (c, s) = setup(steps).await?;
        let events = Mutex::new(Vec::new());
        let result = firmware::upload(&c, &file, true, &|n, total| {
            events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((n, total));
        })
        .await;
        s.finish().await?;
        match fail {
            Some(0) => assert!(matches!(result, Err(Refused(m)) if m.contains("public key"))),
            Some(_) => assert!(matches!(result, Err(Refused(m)) if m.contains("fixture error"))),
            None => result?,
        }
        assert_eq!(
            events.into_inner().map_err(|_| "progress poisoned")?,
            [(1, 2), (2, 2)][..fail.unwrap_or(2)]
        );
    }
    Ok(())
}

#[tokio::test]
async fn failed_preflight_reads_never_trigger_writes_or_translate_install_codes() -> Test {
    let (c, s) = setup(vec![
        get(STATUS, json!({})).fail(1509),
        get(CONFIG, json!({})).fail(9000),
        get("v1/firmware/status/clean", json!({})).fail(1505),
    ])
    .await?;
    assert!(matches!(
        firmware::install(&c, true).await,
        Err(Api { code: 1509, .. })
    ));
    let change = ConfigChange {
        auto_update: Some(2),
        interval: None,
    };
    assert!(matches!(
        firmware::set_config(&c, &change, true).await,
        Err(Api { code: 9000, .. })
    ));
    assert!(matches!(
        firmware::clean(&c).await,
        Err(Api { code: 1505, .. })
    ));
    s.finish().await
}

#[tokio::test]
async fn expired_single_chunk_upload_is_never_replayed() -> Test {
    let dir = Scratch::new()?;
    let path = dir.0.join("tiny.img");
    fs::write(&path, b"abc")?;
    let request = multipart(
        "v1/firmware/manual",
        vec![
            file_part("tiny.img", b"abc".to_vec()),
            field("chunks", "1"),
            field("chunk", "0"),
            field("md5", "900150983cd24fb0d6963f7d28e17f72"),
        ],
    );
    let (c, s) = setup(vec![request.fail(1024)]).await?;
    let result = firmware::upload(&c, &path, true, &|_, _| unreachable!()).await;
    assert!(matches!(result, Err(crate::error::UgosError::LoginExpired)));
    s.finish().await
}
