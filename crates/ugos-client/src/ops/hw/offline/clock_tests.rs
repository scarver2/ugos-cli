use super::{failure, fixture, ok, posts, query, refused, trace};
use crate::error::UgosError;
use crate::ops::hw::clock::{self, ClockMode, TimeChange};
use serde_json::{Value, json};

const CONFIG: &str = "time/config";
const VERIFY: &str = "time/verify/cloud/certificate";
const SERVERS: &str = "time/server";
fn config() -> Value {
    json!({"timezone":"UTC","zoneList":[{"nameInTZDB":"Europe/London","uistring":"London"}],"time":0,"time_set_type":1,"time_show":"old","time_server":"old.test","date_format":"ymd","time_format":"24","extra":42})
}
fn manual(unix: i64) -> TimeChange {
    TimeChange {
        timezone: None,
        mode: Some(ClockMode::Manual(unix)),
    }
}

#[tokio::test]
async fn time_requires_a_change_known_zone_and_listed_server() {
    let (server, c) = fixture(vec![
        ok(CONFIG, config()),
        ok(SERVERS, json!({"result":null})),
    ])
    .await;
    refused(
        clock::set_time(&c, &TimeChange::default(), true).await,
        "nothing",
    );
    let mut change = TimeChange {
        timezone: Some("London".into()),
        mode: Some(ClockMode::Server("new.test".into())),
    };
    refused(clock::set_time(&c, &change, true).await, "not a time zone");
    change.timezone = None;
    refused(
        clock::set_time(&c, &change, true).await,
        "list of time servers",
    );
    trace(
        &server,
        &[
            "GET time/config",
            "GET time/config",
            "GET time/config",
            "GET time/server",
        ],
    );
}

#[tokio::test]
async fn server_mode_zeroes_timestamp_and_omits_manual_and_metadata_fields() {
    let (server,c)=fixture(vec![ok(CONFIG,json!({"time":12345,"time_show":"old","time_set_type":1,"zoneList":[{"nameInTZDB":"Europe/London"}],"date_format":"ymd","time_format":"24","extra":42})),ok(SERVERS,json!({"result":["old.test","new.test"]}))]).await;
    let change = TimeChange {
        timezone: Some("Europe/London".into()),
        mode: Some(ClockMode::Server("new.test".into())),
    };
    let readback = clock::set_time(&c, &change, false).await.unwrap();
    assert_eq!(readback.time, 12345);
    trace(
        &server,
        &[
            "GET time/config",
            "GET time/server",
            "POST time/config",
            "GET time/config",
        ],
    );
    assert_eq!(
        posts(&server, CONFIG),
        [
            json!({"timezone":"Europe/London","time_set_type":0,"time":0,"time_server":"new.test","date_format":"ymd","time_format":"24"})
        ]
    );
}

#[tokio::test]
async fn zone_only_keeps_manual_display_without_certificate_check() {
    let (server, c) = fixture(vec![ok(CONFIG, config())]).await;
    let change = TimeChange {
        timezone: Some("Europe/London".into()),
        mode: None,
    };
    assert_eq!(
        clock::set_time(&c, &change, false).await.unwrap().timezone,
        "UTC"
    );
    trace(
        &server,
        &["GET time/config", "POST time/config", "GET time/config"],
    );
    assert_eq!(
        posts(&server, CONFIG),
        [
            json!({"timezone":"Europe/London","time_set_type":1,"time":0,"time_show":"old","time_server":"old.test","date_format":"ymd","time_format":"24"})
        ]
    );
}

#[tokio::test]
async fn manual_time_includes_both_limits_and_formats_negative_epochs() {
    for (unix, display) in [
        (-158_112_000, "1964-12-28 00:00:00"),
        (-1, "1969-12-31 23:59:59"),
        (158_112_000, "1975-01-05 00:00:00"),
        (951_782_400, "2000-02-29 00:00:00"),
    ] {
        let mut initial = config();
        initial["time_set_type"] = json!(0);
        if unix == 951_782_400 {
            initial["time"] = json!(951_782_399);
        }
        let (server, c) = fixture(vec![ok(CONFIG, initial)]).await;
        assert_eq!(
            clock::set_time(&c, &manual(unix), false)
                .await
                .unwrap()
                .time_set_type,
            0
        );
        trace(
            &server,
            &[
                "GET time/config",
                "GET time/config",
                "GET time/verify/cloud/certificate",
                "POST time/config",
                "GET time/config",
            ],
        );
        query(&server, VERIFY, &format!("time={unix}"));
        assert_eq!(
            posts(&server, CONFIG),
            [
                json!({"timezone":"UTC","time_set_type":1,"time":unix,"time_show":display,"time_server":"old.test","date_format":"ymd","time_format":"24"})
            ]
        );
    }
}

#[tokio::test]
async fn force_cannot_override_clock_range() {
    let (server, c) = fixture(vec![ok(CONFIG, config())]).await;
    for unix in [-158_112_001, 158_112_001] {
        refused(clock::set_time(&c, &manual(unix), true).await, "five years");
    }
    trace(&server, &["GET time/config"; 4]);
}

#[tokio::test]
async fn failed_certificate_requires_force_before_writing() {
    let (server, c) = fixture(vec![ok(CONFIG, config()), failure(VERIFY)]).await;
    assert!(
        matches!(clock::set_time(&c,&manual(60),false).await,Err(UgosError::NeedsForce(message)) if message.contains("certificate"))
    );
    trace(
        &server,
        &[
            "GET time/config",
            "GET time/config",
            "GET time/verify/cloud/certificate",
        ],
    );
    assert_eq!(
        clock::set_time(&c, &manual(60), true).await.unwrap().time,
        0
    );
    assert_eq!(
        posts(&server, CONFIG)[0]["time_show"],
        "1970-01-01 00:01:00"
    );
    assert_eq!(server.ending_with(VERIFY).len(), 2);
}

#[tokio::test]
async fn default_and_blank_servers_do_not_even_fetch_the_list() {
    let (server, c) = fixture(vec![]).await;
    refused(clock::add_server(&c, "   ").await, "empty");
    refused(clock::remove_server(&c, "pool.ntp.org").await, "default");
    trace(&server, &[]);
}

#[tokio::test]
async fn server_mutations_check_membership_and_request_readback() {
    // The static route returns the same body on each GET. The trace checks that each mutation requests readback.
    let (server, c) = fixture(vec![ok(SERVERS, json!({"result":["old.test"]}))]).await;
    refused(clock::add_server(&c, "old.test").await, "already");
    refused(clock::remove_server(&c, "new.test").await, "not in");
    assert_eq!(
        clock::add_server(&c, "new.test").await.unwrap(),
        ["old.test"]
    );
    assert_eq!(
        clock::remove_server(&c, "old.test").await.unwrap(),
        ["old.test"]
    );
    assert_eq!(posts(&server, SERVERS), [json!({"time_server":"new.test"})]);
    assert_eq!(
        posts(&server, "time/server/delete"),
        [json!({"time_server":"old.test"})]
    );
    trace(
        &server,
        &[
            "GET time/server",
            "GET time/server",
            "GET time/server",
            "POST time/server",
            "GET time/server",
            "GET time/server",
            "POST time/server/delete",
            "GET time/server",
        ],
    );
}

#[tokio::test]
async fn server_delete_error_stops_before_readback() {
    let (server, c) = fixture(vec![
        ok(SERVERS, json!({"result":["old.test"]})),
        failure("time/server/delete"),
    ])
    .await;
    assert!(matches!(
        clock::remove_server(&c, "old.test").await,
        Err(UgosError::ParameterError(_))
    ));
    trace(&server, &["GET time/server", "POST time/server/delete"]);
}

#[tokio::test]
async fn language_checks_keys_not_labels_and_auto_skips_lookup() {
    let (server, c) = fixture(vec![
        ok(
            "language/list",
            json!({"result":[{"key":"fr","name":"French"}]}),
        ),
        ok("language/global", json!({"result":"fr"})),
    ])
    .await;
    refused(clock::set_language(&c, "French").await, "not a language");
    assert_eq!(clock::set_language(&c, "fr").await.unwrap(), "fr");
    assert_eq!(
        posts(&server, "language/global"),
        [json!({"language":"fr"})]
    );
    let (server, c) = fixture(vec![ok("language/global", json!({"result":42}))]).await;
    assert_eq!(clock::set_language(&c, "auto").await.unwrap(), "auto");
    trace(&server, &["POST language/global", "GET language/global"]);
    assert_eq!(
        posts(&server, "language/global"),
        [json!({"language":"auto"})]
    );
}

#[tokio::test]
async fn hostname_validation_precedes_post_and_readback_ignores_case() {
    let (server, c) = fixture(vec![ok(
        "sysinfo/machine/common",
        json!({"common":{"nas_name":"NAS-1"}}),
    )])
    .await;
    for bad in ["é", "host.local", "abcdefghijklmnop", "1nas", "nas-"] {
        assert!(matches!(
            clock::set_hostname(&c, bad).await,
            Err(UgosError::Refused(_))
        ));
    }
    trace(&server, &[]);
    clock::check_hostname("abcdefghijklmno").unwrap();
    assert_eq!(clock::set_hostname(&c, "nas-1").await.unwrap(), "NAS-1");
    refused(clock::set_hostname(&c, "different").await, "NAS-1");
    assert_eq!(
        posts(&server, "sysinfo/machine/hostname"),
        [json!({"hostname":"nas-1"}), json!({"hostname":"different"})]
    );
}

#[tokio::test]
async fn finder_requires_an_edit_preserves_other_switch_and_detects_stale_state() {
    let (server, c) = fixture(vec![ok(
        "sysinfo/finder/get",
        json!({"improvement_enable":1,"web_find":0}),
    )])
    .await;
    refused(clock::set_finder(&c, None, None).await, "nothing");
    trace(&server, &[]);
    assert_eq!(
        clock::set_finder(&c, None, Some(false))
            .await
            .unwrap()
            .improvement_enable,
        1
    );
    refused(
        clock::set_finder(&c, Some(false), Some(true)).await,
        "switches",
    );
    assert_eq!(
        posts(&server, "sysinfo/finder/set"),
        [
            json!({"improvement_enable":1,"web_find":0}),
            json!({"improvement_enable":0,"web_find":1})
        ]
    );
}
