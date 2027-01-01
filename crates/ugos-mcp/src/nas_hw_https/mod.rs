//! Exercise the MCP handlers with a pinned loopback NAS. The fixture uses
//! Python 3 and openssl so no TLS dependencies or keys are added to MCP.
#![allow(clippy::unwrap_used)]

use super::{Parameters, TargetConfig, UgosMcp};
use serde_json::{Value, json};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, Command},
    time::timeout,
};
use ugos_client::{CertFingerprint, Credentials, Session, TlsPolicy, UgosClient};

struct Nas {
    mcp: UgosMcp,
    child: Child,
    expected: Vec<Value>,
}

struct Exchange(Value, Value);
fn get(path: &str, data: &Value) -> Exchange {
    Exchange(
        json!(["GET", format!("/ugreen/v1/{path}?token=synthetic"), null]),
        json!({"code":200,"msg":"","data":data}),
    )
}
fn post(path: &str, body: &Value) -> Exchange {
    Exchange(
        json!(["POST", format!("/ugreen/v1/{path}?token=synthetic"), body]),
        json!({"code":200,"msg":"","data":null}),
    )
}

impl Nas {
    async fn start(script: Vec<Exchange>) -> Self {
        // Apple's system Python uses LibreSSL without TLS 1.3.
        let python = if cfg!(target_os = "macos")
            && std::path::Path::new("/opt/homebrew/bin/python3").exists()
        {
            "/opt/homebrew/bin/python3"
        } else {
            "python3"
        };
        let mut child = Command::new(python)
            .args(["-I", "-c", include_str!("fixture.py")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut hello = String::new();
        let bytes = timeout(
            Duration::from_secs(15),
            BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut hello),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(bytes > 0, "HTTPS fixture failed to start");
        let (port, der): (u16, Vec<u8>) = serde_json::from_str(&hello).unwrap();
        let target = TargetConfig {
            name: "loopback".into(),
            host: "127.0.0.1".into(),
            port,
            creds: Credentials {
                username: String::new(),
                password: String::new(),
                otp: None,
                otp_secret: None,
            },
        };
        let session = Session {
            token: "synthetic".into(),
            public_key: String::new(),
        };
        let client = UgosClient::from_session(
            &target.host,
            port,
            target.creds.clone(),
            session,
            &TlsPolicy::Pinned(CertFingerprint::of(&der)),
        )
        .unwrap();
        let mcp = UgosMcp::new(vec![target]);
        mcp.clients["loopback"].set(client).unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut expected = vec![];
        for Exchange(request, response) in script {
            expected.push(request);
            input
                .write_all(format!("{response}\n").as_bytes())
                .await
                .unwrap();
        }
        Self {
            mcp,
            child,
            expected,
        }
    }

    async fn verify(self) {
        let output = timeout(Duration::from_secs(8), self.child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(output.status.success());
        let actual = serde_json::Deserializer::from_slice(&output.stdout)
            .into_iter::<Value>()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(actual, self.expected);
    }
}

fn args<T: serde::de::DeserializeOwned>(value: Value) -> Parameters<T> {
    Parameters(serde_json::from_value(value).unwrap())
}
fn decoded(text: &str) -> Value {
    assert!(!text.starts_with("error:"), "{text}");
    serde_json::from_str(text).unwrap()
}

#[tokio::test]
async fn cpu_mode_maps_save_and_checks_readback() {
    let path = "hardware/cpu/config";
    let before = json!({"isSupport":1,"frequency":1});
    let after = json!({"isSupport":1,"frequency":2});
    let nas = Nas::start(vec![
        get(path, &before),
        get(path, &before),
        post("hardware/cpu/frequency", &json!({"frequency":2})),
        get(path, &after),
        get(path, &after),
        post("hardware/cpu/frequency", &json!({"frequency":0})),
        get(path, &after),
    ])
    .await;
    let m = &nas.mcp;
    assert_eq!(decoded(&m.ugos_hw_cpu(args(json!({}))).await), before);
    assert_eq!(
        decoded(&m.ugos_hw_cpu_set(args(json!({"mode":"save"}))).await),
        after
    );
    assert_eq!(
        m.ugos_hw_cpu_set(args(json!({"mode":"high"}))).await,
        "error: UGOS accepted the request but the CPU mode did not change"
    );
    nas.verify().await;
}

#[tokio::test]
async fn zram_reports_success_only_after_confirmation() {
    let nas = Nas::start(vec![
        post("hardware/zram/start", &json!({})),
        get("hardware/zram/config", &json!({"enable":true})),
        post("hardware/zram/start", &json!({})),
        get("hardware/zram/config", &json!({"enable":false})),
    ])
    .await;
    assert_eq!(
        nas.mcp.ugos_hw_zram_on(args(json!({}))).await,
        "Memory compression is on"
    );
    assert_eq!(
        nas.mcp.ugos_hw_zram_on(args(json!({}))).await,
        "error: UGOS accepted the request but memory compression is off"
    );
    nas.verify().await;
}

#[tokio::test]
async fn clock_projects_zones_and_preserves_formats_when_switching_to_ntp() {
    let zones = json!([{"nameInTZDB":"Europe/Berlin","uistring":"Berlin"}]);
    let config = json!({"timezone":"UTC","time":123,"time_show":"old","time_set_type":1,"time_server":"","time_format":"24","date_format":"YYYY-MM-DD","zoneList":zones});
    let body = json!({"timezone":"Europe/Berlin","time":0,"time_set_type":0,"time_server":"ntp.invalid","time_format":"24","date_format":"YYYY-MM-DD"});
    let mut after = body.clone();
    after["time"] = json!(456);
    after["time_show"] = json!("updated");
    after["zoneList"] = zones.clone();
    let path = "time/config";
    let nas = Nas::start(vec![
        get(path, &config),
        get(path, &config),
        get(path, &config),
        get("time/server", &json!({"result":["ntp.invalid"]})),
        post(path, &body),
        get(path, &after),
    ])
    .await;
    let m = &nas.mcp;
    assert_eq!(decoded(&m.ugos_time_show(args(json!({}))).await), config);
    assert_eq!(decoded(&m.ugos_time_zones(args(json!({}))).await), zones);
    assert_eq!(
        decoded(
            &m.ugos_time_set(args(
                json!({"timezone":"Europe/Berlin","server":"ntp.invalid"})
            ))
            .await
        ),
        after
    );
    nas.verify().await;
}

#[tokio::test]
async fn unknown_zone_and_missing_server_stop_before_post() {
    let nas = Nas::start(vec![
        get("time/config", &json!({"zoneList":null})),
        get("time/config", &json!({})),
        get("time/server", &json!({"result":null})),
    ])
    .await;
    assert_eq!(
        nas.mcp.ugos_time_set(args(json!({"timezone":"UTC"}))).await,
        "error: 'UTC' is not a time zone of this NAS"
    );
    assert_eq!(
        nas.mcp
            .ugos_time_set(args(json!({"server":"missing.invalid"})))
            .await,
        "error: 'missing.invalid' is not in the list of time servers"
    );
    nas.verify().await;
}

#[tokio::test]
async fn hardware_api_failure_and_malformed_server_list_are_not_defaults() {
    let mut fan = get("hardware/fan/config", &json!(null));
    fan.1 = json!({"code":2031,"msg":"fan unavailable","data":null});
    let nas = Nas::start(vec![fan, get("time/server", &json!({"result":[42]}))]).await;
    assert_eq!(
        nas.mcp.ugos_hw_fan(args(json!({}))).await,
        "error: operation failed: fan unavailable"
    );
    let error = nas.mcp.ugos_time_servers(args(json!({}))).await;
    assert!(
        error.starts_with("error: invalid type: integer `42`"),
        "{error}"
    );
    nas.verify().await;
}
