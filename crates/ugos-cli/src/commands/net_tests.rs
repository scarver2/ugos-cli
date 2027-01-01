//! Exercise the actual command dispatcher, client and output writers. Only the
//! HTTPS peer is synthetic. No CLI environment, session cache or login is used.
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::time::timeout;
use ugos_client::{Credentials, Session, TlsPolicy, UgosClient};

use super::net::net;
use crate::cli::{
    NetAction,
    OutputFormat::{self, Json, Table},
};

mod net_links_tests;

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    action: NetAction,
}

// The CLI has no TLS server dependency. Use Python's standard library and
// an ephemeral self-signed certificate, removed before accepting connections.
// Stdin EOF marks completion even for commands that correctly stop early.
const PEER: &str = r"
import socketserver, http.server, json, os, select, ssl, subprocess, sys, tempfile
responses = iter(json.loads(sys.argv[1]))
requests = []
class Peer(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        requests.append([self.command, self.path, json.loads(body or b'null')])
        data = next(responses, None)
        reply = dict(code=200, msg='ok', data=data) if data is not None else dict(code=500, msg='fixture refused', data={})
        payload = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    do_POST = do_GET
    def log_message(self, *args): pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
with tempfile.TemporaryDirectory() as home:
    os.environ['HOME'] = home
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048',
                    '-nodes','-subj','/CN=localhost','-keyout','key','-out','cert'], cwd=home,
                   stdin=subprocess.DEVNULL, check=True, stderr=subprocess.PIPE, timeout=5)
    ctx.load_cert_chain(home+'/cert', home+'/key')
# Unlike HTTPServer, TCPServer does not perform a reverse DNS lookup.
class Server(socketserver.TCPServer):
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(5)
        return ctx.wrap_socket(sock, server_side=True), addr
with Server(('127.0.0.1', 0), Peer) as server:
    print(server.server_address[1], flush=True)
    while server in select.select([server, sys.stdin], [], [], 15)[0]:
        server.handle_request()
    print(json.dumps(requests))
";

type Step = (&'static str, Value);

async fn run(
    args: &str,
    fmt: OutputFormat,
    steps: &[Step],
    error: Option<&str>,
) -> Result<(String, Vec<Value>)> {
    let action =
        Args::try_parse_from(std::iter::once("net").chain(args.split_whitespace()))?.action;
    let replies: Vec<_> = steps.iter().map(|(_, data)| data).collect();
    let mut child = Command::new("python3")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin")
        .env("HOME", "/nonexistent")
        .env("TMPDIR", std::env::temp_dir())
        .args(["-I", "-c", PEER, &serde_json::to_string(&replies)?])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stdout.take().context("peer stdout")?).lines();
    let port = timeout(Duration::from_secs(10), lines.next_line())
        .await??
        .context("peer startup")?
        .parse()?;
    let client = UgosClient::from_session(
        "127.0.0.1",
        port,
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
    )?
    .without_reauthentication();
    let mut out = Vec::new();
    let result = timeout(
        Duration::from_secs(12),
        net(&client, &action, fmt, &mut out),
    )
    .await?;
    drop(child.stdin.take());
    let trace = timeout(Duration::from_secs(5), lines.next_line())
        .await??
        .context("peer trace")?;
    assert!(child.wait().await?.success());
    let requests: Vec<(String, String, Value)> = serde_json::from_str(&trace)?;
    assert_eq!(
        requests.len(),
        steps.len(),
        "{args}: {requests:?} {result:?}"
    );
    let mut bodies = Vec::new();
    for ((method, path, body), (route, _)) in requests.into_iter().zip(steps) {
        let (verb, target) = route.split_once(' ').context("method and route")?;
        let normalized = path.replace("?token=&", "?").replace("?token=", "");
        assert_eq!(method, verb, "{args}");
        assert_eq!(normalized, format!("/ugreen/v1/network/{target}"), "{args}");
        if verb == "POST" {
            bodies.push(body);
        }
    }
    if let Some(expected) = error {
        let err = result.err().context("expected refusal")?;
        assert!(err.to_string().contains(expected), "{args}: {err:#}");
        assert_eq!(out, b"");
    } else {
        result?;
    }
    Ok((String::from_utf8(out)?, bodies))
}

async fn reject(args: &str, steps: &[Step], error: &str) -> Result<()> {
    run(args, Json, steps, Some(error)).await.map(|_| ())
}
async fn json_out(args: &str, steps: &[Step]) -> Result<Value> {
    Ok(serde_json::from_str(
        &run(args, Json, steps, None).await?.0,
    )?)
}
async fn table(args: &str, steps: &[Step]) -> Result<String> {
    Ok(run(args, Table, steps, None).await?.0)
}
fn interfaces() -> Step {
    (
        "GET iface/list",
        json!({"ifaces":[{"interface":"eth0","label":"Office","ipv4":{"protocol":"dhcp","ipaddr":"127.0.0.1"},"mtu":1500}]}),
    )
}

#[tokio::test]
async fn interfaces_by_label_and_name() -> Result<()> {
    assert_eq!(
        json_out("list", &[interfaces()]).await?[0]["label"],
        "Office"
    );
    assert!(table("list", &[interfaces()]).await?.contains("eth0"));
    assert_eq!(
        json_out("show office", &[interfaces()]).await?["interface"],
        "eth0"
    );
    assert!(
        table("show eth0", &[interfaces()])
            .await?
            .contains("127.0.0.1")
    );
    reject("show absent", &[interfaces()], "absent").await?;
    reject(
        "list",
        &[("GET iface/list", Value::Null)],
        "fixture refused",
    )
    .await
}

#[tokio::test]
async fn invalid_changes_stop_before_write() -> Result<()> {
    for (args, why) in [
        ("set eth0", "nothing to change"),
        ("set eth0 --mtu jumbo", "number or 'auto'"),
        ("dns", "nothing to change"),
        ("proxy set", "give --all"),
        ("proxy set --all bad", "not IP:PORT"),
        ("proxy set --https x:no", "not a port"),
        ("wifi edit wlan0 Lab", "--auto-join"),
        ("flow add all --max-rate 20", "give --all-ports"),
        ("flow add all --ports 3-2 --max-rate 20", "below the second"),
        ("bridge create eth0 wlan0", "cannot be bridged"),
    ] {
        reject(args, &[], why).await?;
    }
    reject("set eth0 --dhcp", &[interfaces()], "pass --force").await?;
    reject("set eth0 --link-local", &[interfaces()], "ipv4ll").await?;
    reject(
        "set eth0 --bond-mode balance-alb",
        &[interfaces()],
        "only a bond",
    )
    .await
}
fn moved(route: &'static str) -> Step {
    (
        route,
        json!({"result":[{"ipaddr":"192.0.2.8"},{"ipaddr":""},{"ipaddr":"2001:db8::8"}]}),
    )
}
#[tokio::test]
async fn interface_write_and_readback() -> Result<()> {
    let mut after = interfaces();
    after.1["ifaces"][0]["mtu"] = json!(1600);
    let (out, posts) = run(
        "set eth0 --force --dhcp --mtu 1600 --dns 192.0.2.1,,192.0.2.2 --default-route --ipv6 off",
        Json,
        &[interfaces(), moved("POST iface/set"), after],
        None,
    )
    .await?;
    let value: Value = serde_json::from_str(&out)?;
    assert_eq!(value["iface"]["mtu"], 1600);
    assert_eq!(value["new_addresses"][0]["ipaddr"], "192.0.2.8");
    assert_eq!(posts[0]["mtu_manual"], 1);
    assert_eq!(posts[0]["ipv4"]["dns"], json!(["192.0.2.1", "192.0.2.2"]));
    assert_eq!(posts[0]["ipv4"]["route"], 1);
    assert_eq!(posts[0]["ipv6"]["protocol"], "disable");
    Ok(())
}
#[tokio::test]
async fn interface_moved_after_static_change() -> Result<()> {
    let (out,posts)=run("set eth0 --force --ip 192.0.2.8 --netmask 255.255.255.0 --gateway 192.0.2.1 --mtu AuTo --no-default-route --ipv6 static --ipv6-address 2001:db8::8 --ipv6-prefix 64 --ipv6-gateway 2001:db8::1 --ipv6-dns 2001:db8::2",Table,&[interfaces(),moved("POST iface/set"),("GET iface/list",Value::Null)],None).await?;
    assert!(out.contains("may have moved to: 192.0.2.8, 2001:db8::8"));
    assert_eq!(posts[0]["mtu"], 0);
    assert_eq!(posts[0]["ipv4"]["protocol"], "static");
    assert_eq!(posts[0]["ipv6"]["ipaddr"], "2001:db8::8/64");
    Ok(())
}
#[tokio::test]
async fn interface_table_reports_update() -> Result<()> {
    let out = table(
        "set eth0 --force --mtu 1500",
        &[interfaces(), moved("POST iface/set"), interfaces()],
    )
    .await?;
    assert!(out.contains("Updated 'eth0'"));
    Ok(())
}
const SETTINGS: &str = "GET general/get";
const GATEWAYS: &str = "GET general/gateway_get";
fn gateways() -> Step {
    (
        GATEWAYS,
        json!({"ipv4":[{"interface":"eth0","gateway":"192.0.2.1"}],"ipv6":[{"interface":"eth1","gateway":"2001:db8::1"},{"interface":"eth2","label":"Backup"}]}),
    )
}
fn nominee() -> Step {
    (
        "GET ipv6/nominate",
        json!({"enabled":true,"interface":"eth1"}),
    )
}
fn settings() -> Step {
    (
        SETTINGS,
        json!({"general":{"dns":["192.0.2.53"],"dns_mode":1},"proxy":{"enable":1,"auth":{"username":"hidden-marker"},"list":[{"host":"192.0.2.3","port":8888,"protocol":"all"}]}}),
    )
}
fn save(reboot: bool) -> Step {
    ("POST general/set", json!({"reboot":reboot}))
}
#[tokio::test]
async fn general_and_proxy_show_only_public_fields() -> Result<()> {
    let steps = [settings(), gateways(), nominee()];
    for args in ["general", "proxy show"] {
        let out = table(args, &steps).await?;
        assert!(out.contains("192.0.2.3:8888") && !out.contains("hidden-marker"));
    }
    let general = json_out("general", &steps).await?;
    assert_eq!(general["ipv6"]["interface"], "eth1");
    assert_eq!(general["dns"], json!(["192.0.2.53"]));
    let proxy = json_out("proxy show", &[settings()]).await?;
    assert_eq!(general["proxy"], proxy);
    assert_eq!(
        proxy,
        json!({"enable":1,"list":settings().1["proxy"]["list"]})
    );
    reject(
        "general",
        &[settings(), (GATEWAYS, Value::Null)],
        "fixture refused",
    )
    .await
}
#[tokio::test]
async fn gateway_order_changes_only_selected_family() -> Result<()> {
    let out = table("gateway list", &[gateways()]).await?;
    assert!(out.contains("192.0.2.1") && out.contains("2001:db8::1"));
    let mut after = gateways();
    after.1["ipv6"]
        .as_array_mut()
        .context("gateways")?
        .reverse();
    let (out, posts) = run(
        "gateway order backup --ipv6",
        Json,
        &[gateways(), ("POST general/gateway_set", json!({})), after],
        None,
    )
    .await?;
    assert_eq!(posts[0]["ipv6"][1]["priority"], 1);
    assert_eq!(posts[0]["ipv4"][0]["interface"], "eth0");
    assert_eq!(
        serde_json::from_str::<Value>(&out)?["ipv6"][0]["interface"],
        "eth2"
    );
    reject("gateway order missing", &[gateways()], "has no gateway").await
}
#[tokio::test]
async fn dns_flags_reboot_and_stale_readback() -> Result<()> {
    let after = json!({"general":{"dns_mode":1,"dns":["192.0.2.53","192.0.2.54"],"multiple_gateways":1,"prior_ipv4":1,"clash_check":1}});
    let (out,posts)=run("dns --server 192.0.2.53 --server 192.0.2.54 --multiple-gateways --prefer-ipv4 --clash-check",Json,&[settings(),save(false),(SETTINGS,after.clone())],None).await?;
    for key in ["dns", "multiple_gateways", "prior_ipv4", "clash_check"] {
        assert_eq!(posts[0]["general"][key], after["general"][key]);
    }
    assert_eq!(
        serde_json::from_str::<Value>(&out)?,
        json!({"dns":after["general"]["dns"],"dns_mode":1,"reboot":false})
    );
    let out = table(
        "dns --auto --prefer-ipv6 --single-gateway --no-clash-check",
        &[
            (SETTINGS, after),
            save(true),
            (SETTINGS, json!({})),
            gateways(),
            nominee(),
        ],
    )
    .await?;
    assert!(out.contains("asks for a reboot") && out.contains("automatic (DHCP)"));
    reject(
        "dns --auto",
        &[settings(), save(false), settings()],
        "settings did not change",
    )
    .await
}
#[tokio::test]
async fn proxy_split_all_and_off() -> Result<()> {
    let mut off = settings();
    off.1["proxy"]["enable"] = json!(0);
    let split = (
        SETTINGS,
        json!({"proxy":{"enable":1,"list":[{"host":"192.0.2.3","protocol":"http","port":80},{"host":"192.0.2.4","protocol":"https","port":443}]}}),
    );
    let (out, posts) = run(
        "proxy set --http 192.0.2.3:80 --https 192.0.2.4:443 --local",
        Table,
        &[off.clone(), save(true), split.clone()],
        None,
    )
    .await?;
    assert_eq!(posts[0]["proxy"]["list"], split.1["proxy"]["list"]);
    assert_eq!(posts[0]["proxy"]["local_proxy"], 1);
    assert!(out.contains("Proxy set; UGOS asks for a reboot"));
    assert_eq!(
        json_out(
            "proxy set --all 192.0.2.3:8888",
            &[off.clone(), save(false), settings()]
        )
        .await?["message"],
        "Proxy set"
    );
    assert_eq!(
        json_out("proxy off", &[settings(), save(false), off]).await?["message"],
        "Proxy off"
    );
    reject(
        "proxy off",
        &[settings(), save(false), settings()],
        "proxy did not change",
    )
    .await
}
