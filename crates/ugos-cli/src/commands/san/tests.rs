//! Exercise the real parser, dispatcher and HTTPS client with a synthetic session.
//! Python 3 and OpenSSL supply TLS without adding dependencies. Windows Known
//! Folders cannot be isolated by setting HOME.

#![allow(clippy::unwrap_used)]

use std::{env, fs, process::Command};

use anyhow::Result;
use clap::Parser;
use serde_json::{Value, json};
use ugos_client::{Credentials, Session, TlsPolicy, UgosClient};

use crate::cli::Cli;

// Each command supplies an ordered response queue. Record the request before
// sending its response so the child can verify even unexpected extra calls.
const SERVER: &str = r"
import base64, json, os, ssl, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

class Handler(BaseHTTPRequestHandler):
    def handle_request(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get('Content-Length', 0))).decode()
        if body and self.headers.get_content_type() == 'application/json':
            body = json.loads(body)
        params = dict(parse_qsl(url.query, keep_blank_values=True))
        params.pop('token', None)
        requests = json.loads(Path('requests').read_text())
        replies = json.loads(Path('replies').read_text())
        data = replies[len(requests)] if len(requests) < len(replies) else None
        path = url.path.replace('/ugreen/v1/', '', 1).replace('/ugreen/v2/', 'v2/', 1)
        requests.append(dict(route=self.command + ' ' + path, query=params, body=body,
                             confirmation=self.headers.get('X-CurPass-Token', '')))
        Path('requests').write_text(json.dumps(requests))
        payload = json.dumps(dict(code=4321 if data is None else 200,
                                  msg='fixture', data=data)).encode()
        self.send_response(200)
        if path == 'verify/check':
            self.send_header('X-Rsa-Token', base64.b64encode(Path('public').read_bytes()).decode())
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = handle_request

    def log_message(self, *args):
        pass

with tempfile.TemporaryDirectory() as home, TCPServer(('127.0.0.1', 0), Handler) as server:
    if 'LLVM_PROFILE_FILE' in os.environ:
        os.environ['LLVM_PROFILE_FILE'] = os.path.abspath(os.environ['LLVM_PROFILE_FILE'])
    os.chdir(home)
    os.environ.update(HOME=home, XDG_CONFIG_HOME=home, NO_PROXY='*')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-subj', '/CN=localhost', '-keyout', 'key', '-out', 'cert'],
                   check=True, timeout=15, stderr=subprocess.DEVNULL)
    subprocess.run(['openssl', 'pkey', '-in', 'key', '-pubout', '-out', 'public'],
                   check=True, timeout=10)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain('cert', 'key')
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    os.environ['UGOS_SAN_TEST_PORT'] = str(server.server_address[1])
    if sys.argv[2].endswith('setting_changes'):
        os.environ.update(UGOS_CHAP_PASSWORD=sys.argv[3], UGOS_CHAP_MUTUAL_PASSWORD=sys.argv[4])
    data = b'StdinSecret123\r\n'
    child = subprocess.run([sys.argv[1], '--exact', sys.argv[2]], timeout=60,
                           input=data, capture_output=True)
    if child.returncode:
        sys.stderr.buffer.write(child.stdout + child.stderr)
        sys.exit(1)
    assert Path('passed').exists(), 'child test did not run'
";

#[derive(serde::Deserialize)]
struct Request {
    route: String,
    query: Value,
    body: Value,
    confirmation: String,
}

const SECRETS: [&str; 4] = [
    "offline-session",
    "Synthetic1234",
    "Synthetic5678",
    "StdinSecret123",
];

struct Fixture {
    client: UgosClient,
    runtime: tokio::runtime::Runtime,
}

impl Fixture {
    fn isolated(cases: fn(&Self)) -> Result<()> {
        let Ok(port) = env::var("UGOS_SAN_TEST_PORT") else {
            let mut python = Command::new("python3");
            let _ = python
                .env_clear()
                .env("PATH", env::var_os("PATH").unwrap_or_default());
            if let Some(profile) = env::var_os("LLVM_PROFILE_FILE") {
                let _ = python.env("LLVM_PROFILE_FILE", profile);
            }
            let status = python
                .args(["-I", "-c", SERVER])
                .arg(env::current_exe()?)
                .arg(std::thread::current().name().unwrap())
                // Feed the same synthetic values checked by the redaction assertions.
                .args(&SECRETS[1..=2])
                .status()?;
            anyhow::ensure!(status.success(), "isolated test failed");
            return Ok(());
        };
        assert_eq!(env::current_dir()?, fs::canonicalize(env::var("HOME")?)?);
        let client = UgosClient::from_session(
            "127.0.0.1",
            port.parse()?,
            Credentials {
                username: "fixture".into(),
                password: "fake".into(),
                otp: None,
                otp_secret: None,
            },
            Session {
                token: "offline-session".into(),
                public_key: fs::read_to_string("public")?,
            },
            &TlsPolicy::Insecure,
        )?;
        cases(&Self {
            client,
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
        });
        fs::write("passed", "")?;
        Ok(())
    }

    #[track_caller]
    fn dispatch(
        &self,
        args: &str,
        steps: &[Step],
        format: &str,
        mut out: &mut dyn std::io::Write,
    ) -> (Result<()>, Vec<Request>) {
        let cli = Cli::try_parse_from(
            ["ugos", "-o", format, "san"]
                .into_iter()
                .chain(args.split_whitespace()),
        )
        .unwrap();
        fs::write("requests", "[]").unwrap();
        fs::write(
            "replies",
            serde_json::to_vec(&steps.iter().map(|s| &s.1).collect::<Vec<_>>()).unwrap(),
        )
        .unwrap();
        let result = self.runtime.block_on(crate::commands::run(
            &self.client,
            &cli.command,
            cli.output,
            &mut out,
        ));
        let recorded = fs::read_to_string("requests").unwrap();
        let requests: Vec<Request> = serde_json::from_str(&recorded).unwrap();
        let routes: Vec<_> = requests.iter().map(|r| r.route.as_str()).collect();
        assert_eq!(
            routes,
            steps.iter().map(|s| s.0).collect::<Vec<_>>(),
            "{args}: {result:?}"
        );
        let diagnostic = format!("{result:?}");
        for secret in SECRETS {
            assert!(!diagnostic.contains(secret));
            assert!(!recorded.contains(secret));
        }
        (result, requests)
    }

    #[track_caller]
    fn invoke(
        &self,
        args: &str,
        steps: &[Step],
        format: &str,
        error: Option<&str>,
    ) -> (String, Vec<Request>) {
        let mut out = Vec::new();
        let (result, requests) = self.dispatch(args, steps, format, &mut out);
        let text = String::from_utf8(out).unwrap();
        for secret in SECRETS {
            assert!(!text.contains(secret));
        }
        if let Some(expected) = error {
            assert!(text.is_empty(), "{args}: {text}");
            let message = result.unwrap_err().to_string();
            assert!(message.contains(expected), "{args}: {message}");
        } else {
            assert!(result.is_ok(), "{args}: {result:?}");
        }
        (text, requests)
    }

    #[track_caller]
    fn json_with_requests(&self, args: &str, steps: &[Step]) -> (Value, Vec<Request>) {
        let (text, requests) = self.invoke(args, steps, "json", None);
        (serde_json::from_str(&text).unwrap(), requests)
    }

    #[track_caller]
    fn json(&self, args: &str, steps: &[Step]) -> Value {
        self.json_with_requests(args, steps).0
    }

    #[track_caller]
    fn table(&self, args: &str, steps: &[Step], markers: &[&str]) {
        let text = self.invoke(args, steps, "table", None).0;
        for marker in markers {
            assert!(text.contains(marker), "{args}: {text}");
        }
    }

    #[track_caller]
    fn fails(&self, args: &str, steps: &[Step], error: &str) {
        let _ = self.invoke(args, steps, "json", Some(error));
    }
}

type Step = (&'static str, Value);

fn key() -> Step {
    ("POST verify/check", json!({}))
}

fn setting(kind: i64) -> Step {
    (
        "GET iscsi/setting",
        json!({"port":3260,"iqn_prefix":"iqn.lab","type":kind}),
    )
}

#[test]
fn missing_passwords() -> Result<()> {
    Fixture::isolated(|f| {
        for (args, error) in [
            (
                "setting set --chap mutual --chap-user a --chap-mutual-user b",
                "no CHAP password",
            ),
            ("setting set --chap default", "the default CHAP"),
            (
                "target create t --lun disk --chap one-way",
                "needs --chap-user",
            ),
            (
                "target edit t --chap mutual --chap-user a",
                "and --chap-mutual-user",
            ),
            (
                "setting set --chap mutual --chap-mutual-user b",
                "needs --chap-user",
            ),
            (
                "setting set --chap one-way --chap-user a",
                "no CHAP password",
            ),
            (
                "setting set --chap mutual --chap-user a --chap-mutual-user b --chap-password-stdin",
                "no mutual CHAP password",
            ),
        ] {
            f.fails(args, &[], error);
        }
    })
}

#[test]
fn setting_changes() -> Result<()> {
    Fixture::isolated(|f| {
        let available = ("GET iscsi/setting/portCheck", json!({"is_available":true}));
        let save = ("POST iscsi/setting", json!({}));
        f.fails(
            "setting set --iscsi-port 999",
            &[setting(0)],
            "1001 to 65535",
        );
        f.fails(
            "setting set --iscsi-port 3261",
            &[setting(0), available.clone()],
            "pass --force",
        );
        f.fails(
            "setting set --iscsi-port 3261 --force",
            &[setting(0), (available.0, json!({"is_available":false}))],
            "3261 is taken",
        );
        f.fails(
            "setting set --iqn-prefix NEW",
            &[setting(1), save.clone(), setting(1)],
            "setting did not change",
        );
        let (_, r) = f.json_with_requests(
            "setting set --iqn-prefix IQN.NEW",
            &[
                setting(1),
                save.clone(),
                (
                    setting(1).0,
                    json!({"port":3260,"iqn_prefix":"iqn.new","type":1}),
                ),
            ],
        );
        assert_eq!(
            r[1].body,
            json!({"port":3260,"iqn_prefix":"iqn.new","chap_info":{"type":1}})
        );
        let (out, r) = f.json_with_requests(
            "setting set --iscsi-port 3261 --iqn-prefix IQN.NEW --chap off --force",
            &[
                setting(1),
                available,
                save.clone(),
                (setting(0).0, json!({"port":3261,"iqn_prefix":"iqn.new"})),
            ],
        );
        assert_eq!(r[1].query, json!({"port":"3261"}));
        assert_eq!(
            r[2].body,
            json!({"port":3261,"iqn_prefix":"iqn.new","chap_info":{"type":0}})
        );
        assert_eq!(out["port"], 3261);
        let after = (
            setting(2).0,
            json!({"port":3260,"iqn_prefix":"iqn.lab","type":2,"userid":"alpha","mutual_userid":"beta"}),
        );
        f.table(
            "setting show",
            std::slice::from_ref(&after),
            &[
                "3260",
                "iqn.lab",
                "Default CHAP",
                "mutual",
                "alpha",
                "Target CHAP user",
                "beta",
            ],
        );
        let (out, r) = f.json_with_requests(
            "setting set --chap mutual --chap-user alpha --chap-mutual-user beta --force",
            &[setting(0), key(), key(), save, after],
        );
        assert_eq!(out["mutual_userid"], "beta");
        assert_eq!(r[1].body, json!({"username":"fixture"}));
        let chap = &r[3].body["chap_info"];
        assert_eq!(chap["type"], 2);
        assert_eq!(chap["userid"], "alpha");
        assert_eq!(chap["mutual_userid"], "beta");
        for field in ["password", "mutual_password"] {
            assert_eq!(chap[field].as_str().unwrap().len(), 344);
        }
        assert_ne!(chap["password"], chap["mutual_password"]);
    })
}

fn luns() -> Step {
    (
        "GET iscsi/lun",
        json!({"results":[{"name":"disk","id":12,"type":"thin","size":2_147_483_648_i64,"volume_label":"Lab","used_size":1_073_741_824}]}),
    )
}

fn groups() -> Step {
    (
        "GET iscsi/group",
        json!({"results":[{"name":"lab","id":4,"desc":"test","initiator_iqns":["iqn.lab:a","iqn.lab:b"]},{"name":"other","id":5}]}),
    )
}

mod disks;
mod initiators;
mod targets;

#[test]
fn read_errors_stop_dispatch() -> Result<()> {
    Fixture::isolated(|f| {
        for (args, route) in [
            ("setting show", "GET iscsi/setting"),
            ("target list", "GET iscsi/target"),
            ("target edit t --head-crc on", "GET iscsi/target"),
            ("target predict", "GET iscsi/target/predict"),
            ("target connections", "GET iscsi/target/conn"),
            ("group list", "GET iscsi/group"),
        ] {
            f.fails(args, &[(route, Value::Null)], "4321");
        }
    })
}

#[test]
fn plain_text_propagates_write_errors() -> Result<()> {
    Fixture::isolated(|f| {
        let targets = ("GET iscsi/target", json!({"results":[{"id":7,"name":"t"}]}));
        for (args, steps) in [
            (
                "target predict",
                vec![(
                    "GET iscsi/target/predict",
                    json!({"name":"next","iqn":"iqn.lab:next"}),
                )],
            ),
            (
                "target delete t --force",
                vec![
                    targets,
                    ("DELETE iscsi/target", json!({})),
                    ("GET iscsi/target", json!({"results":[]})),
                ],
            ),
            (
                "lun delete disk --force",
                vec![
                    luns(),
                    key(),
                    ("DELETE iscsi/lun", json!({})),
                    ("GET iscsi/lun", json!({"results":[]})),
                ],
            ),
            (
                "group delete lab",
                vec![
                    groups(),
                    ("GET iscsi/group/bind", json!({"result":[]})),
                    ("DELETE iscsi/group", json!({})),
                    ("GET iscsi/group", json!({"results":[]})),
                ],
            ),
        ] {
            // A zero-capacity slice rejects the first nonempty write.
            let mut sink: &mut [u8] = &mut [];
            let (result, _) = f.dispatch(args, &steps, "table", &mut sink);
            let error = result.unwrap_err();
            assert_eq!(
                error.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::WriteZero,
                "{args}"
            );
        }
    })
}
