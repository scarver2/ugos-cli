//! Exercise the actual MCP methods with a cached, synthetic session. Never
//! load a trust store, log in, or complete TLS with the loopback peer.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::{Parameters, TargetConfig, UgosMcp};
use serde_json::{Value, json};
use tokio::{
    net::TcpListener,
    time::{Duration, timeout},
};
use ugos_client::{Credentials, Session, TlsPolicy, ops::hw::ups::Wait};

fn args<T: serde::de::DeserializeOwned>(value: Value) -> Parameters<T> {
    Parameters(serde_json::from_value(value).unwrap())
}

async fn fixture() -> (UgosMcp, TcpListener, u16) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let target = TargetConfig {
        name: "lab".into(),
        host: "127.0.0.1".into(),
        port,
        creds: Credentials {
            username: "fixture".into(),
            password: "fixture-only".into(),
            otp: None,
            otp_secret: None,
        },
    };
    let client = UgosClient::from_session(
        &target.host,
        port,
        target.creds.clone(),
        Session {
            token: "private-marker".into(),
            public_key: String::new(),
        },
        &TlsPolicy::Insecure,
    )
    .unwrap()
    .without_reauthentication();
    let server = UgosMcp::new(vec![target]);
    assert!(server.clients["lab"].set(client).is_ok());
    (server, socket, port)
}

async fn interrupted(socket: &TcpListener, call: impl Future<Output = String>) -> String {
    timeout(Duration::from_secs(5), async {
        let close = async {
            let (stream, peer) = socket.accept().await.unwrap();
            assert!(peer.ip().is_loopback());
            drop(stream);
        };
        let (text, ()) = tokio::join!(call, close);
        assert!(!text.contains("private-marker"));
        assert!(!text.contains("fixture-only"));
        text
    })
    .await
    .unwrap()
}

// The client's sanitized error URL distinguishes routes, including tools
// that deliberately share an endpoint (clock and zone list).
macro_rules! read_routes {
    ($($method:ident => $path:literal),+ $(,)?) => {$(
        #[tokio::test]
        async fn $method() {
            let (server, socket, port) = fixture().await;
            let unknown = server.$method(args(json!({"target":"missing"}))).await;
            assert_eq!(unknown, "unknown target 'missing', available: lab");
            let text = interrupted(&socket, server.$method(args(json!({"target":"LAB"})))).await;
            assert_eq!(text, format!("error: request to https://127.0.0.1:{port}/ugreen/v1/{}?token=REDACTED failed", $path));
        }
    )+};
}

read_routes! {
    ugos_hw_buzzer => "hardware/buzzer/config",
    ugos_hw_buzzer_alarms => "hardware/buzzer/testBuzzer",
    ugos_hw_cpu => "hardware/cpu/config",
    ugos_hw_fan => "hardware/fan/config",
    ugos_hw_led => "hardware/led/config",
    ugos_hw_screen => "hardware/ledscreen/settings",
    ugos_hw_screen_wallpapers => "hardware/ledscreen/wallpaperlist",
    ugos_hw_zram => "hardware/zram/config",
    ugos_hw_power => "hardware/power/config",
    ugos_hw_ups => "hardware/ups/config",
    ugos_hw_ups_mibs => "hardware/ups/snmp/mibs",
    ugos_hw_ups_firmware => "hardware/ups/firmware/info",
    ugos_hw_gpu => "hardware/gpu/list",
    ugos_time_show => "time/config",
    ugos_time_zones => "time/config",
    ugos_time_servers => "time/server",
    ugos_lang_show => "language/global",
    ugos_lang_list => "language/list",
    ugos_terminal_show => "terminal/get",
    ugos_system_finder => "sysinfo/finder/get",
}

#[tokio::test]
async fn unreachable_ups_reports_the_requested_master() {
    let (server, socket, _) = fixture().await;
    let text = interrupted(
        &socket,
        server.ugos_hw_ups_check(args(json!({"name":"127.0.0.2"}))),
    )
    .await;
    assert_eq!(text, "error: no NUT server answers at 127.0.0.2");
}

#[test]
fn ups_source_defaults_and_overrides() {
    let setting = |value| ups_setting(&serde_json::from_value(value).unwrap()).unwrap();
    let usb = setting(json!({"usb":true,"nut_server":true}));
    assert_eq!(usb.source, Source::Usb { nut_server: true });
    assert_eq!(usb.protect_type, 1);
    assert_eq!(usb.wait, Wait::BatteryLow);
    let network = setting(json!({"network":"::1","action":"standby","wait":"now"}));
    assert_eq!(
        network.source,
        Source::Network {
            master_ip: "::1".into()
        }
    );
    assert_eq!(network.protect_type, 0);
    assert_eq!(network.wait, Wait::Immediately);
    let snmp = setting(json!({"snmp":"127.0.0.1","wait":"15m"}));
    assert_eq!(
        snmp.source,
        Source::Snmp {
            ip: "127.0.0.1".into(),
            community: String::new(),
            version: 2,
            mib: "auto".into()
        }
    );
    assert_eq!(snmp.wait, Wait::Custom(15, 1));
    let custom = setting(
        json!({"snmp":"::1","community":"fixture","snmp_version":1,"mib":"test","action":"shutdown","wait":"2h"}),
    );
    assert_eq!(
        custom.source,
        Source::Snmp {
            ip: "::1".into(),
            community: "fixture".into(),
            version: 1,
            mib: "test".into()
        }
    );
    assert_eq!(custom.wait, Wait::Custom(2, 2));
    assert_eq!(custom.protect_type, 1);
}

// Only locally refused inputs: a connection attempt is itself a failure.
macro_rules! rejected {
    ($name:ident, $method:ident, $input:tt, $error:literal) => {
        #[tokio::test]
        async fn $name() {
            let (server, socket, _) = fixture().await;
            let call = server.$method(args(json!($input)));
            let result = tokio::select! {
                result = timeout(Duration::from_secs(5), call) => Some(result.unwrap()),
                _ = socket.accept() => None,
            };
            assert_eq!(result.as_deref(), Some($error));
        }
    };
}
rejected!(cpu_mode, ugos_hw_cpu_set, {"mode":"quiet"}, "error: the CPU mode is high, balanced or save");
rejected!(fan_mode, ugos_hw_fan_set, {"mode":"balanced"}, "error: the fan mode is quiet, auto or full");
rejected!(gpu_mode_invalid, ugos_hw_gpu_mode, {"gpu":"gpu0","mode":"auto"}, "error: the GPU mode is nas or vfio");
rejected!(
    empty_screen,
    ugos_hw_screen_set,
    {},
    "error: nothing to change"
);
rejected!(
    zram_needs_consent,
    ugos_hw_zram_off,
    {},
    "refused: switching memory compression off restarts the NAS. Ask the user; repeat the call with force set only if they agree."
);
rejected!(bad_sleep, ugos_hw_power_set, {"sleep":"5s"}, "error: '5s' is never, or like 20m or 2h");
rejected!(bad_usb_sleep, ugos_hw_power_set, {"sleep":"never","usb_sleep":"soon"}, "error: 'soon' is never, or like 20m or 2h");
rejected!(bad_wake, ugos_hw_power_set, {"wake":"any"}, "error: wake is login or rw");
rejected!(bad_action, ugos_hw_schedule_add, {"days":"daily","time":"00:00","action":"restart"}, "error: the action is on or off");
rejected!(bad_weekday, ugos_hw_schedule_add, {"days":"1,8","time":"00:00","action":"on"}, "error: weekdays are 1 (Monday) to 7 (Sunday)");
rejected!(bad_time, ugos_hw_schedule_add, {"days":"weekend","time":"24:00","action":"off"}, "error: '24:00' is not a time as HH:MM");
rejected!(
    ups_missing,
    ugos_hw_ups_set,
    {},
    "error: give one of usb, snmp and network"
);
rejected!(ups_conflict, ugos_hw_ups_set, {"usb":true,"network":"::1"}, "error: give one of usb, snmp and network");
rejected!(ups_action, ugos_hw_ups_set, {"usb":true,"action":"restart"}, "error: the action is standby or shutdown");
rejected!(ups_wait, ugos_hw_ups_set, {"usb":true,"wait":"30s"}, "error: '30s' is battery-low, now, or like 5m or 2h");
rejected!(clock_conflict, ugos_time_set, {"server":"127.0.0.1","manual_utc":"2026-01-01 00:00:00"}, "error: give a server or a manual time, not both");
rejected!(clock_invalid, ugos_time_set, {"manual_utc":"2026-13-01 00:00:00"}, "error: '2026-13-01 00:00:00' is not YYYY-MM-DD HH:MM:SS");
