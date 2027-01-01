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
import json, os, ssl, subprocess, sys, tempfile, threading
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
        params = dict(parse_qsl(url.query))
        params.pop('token', None)
        requests = json.loads(Path('requests').read_text())
        replies = json.loads(Path('replies').read_text())
        data = replies[len(requests)] if len(requests) < len(replies) else None
        path = url.path.replace('/ugreen/v1/', '', 1).replace('/ugreen/v2/', 'v2/', 1)
        requests.append(dict(route=self.command + ' ' + path, query=params, body=body))
        Path('requests').write_text(json.dumps(requests))
        if isinstance(data, str):
            payload = data.encode()
        else:
            payload = json.dumps(dict(code=4321 if data is None else 200,
                                      msg='fixture', data=data)).encode()
        self.send_response(200)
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
    os.environ['UGOS_SERVICE_TEST_PORT'] = str(server.server_address[1])
    child = subprocess.run([sys.argv[1], '--exact', sys.argv[2]], timeout=60,
                           stdin=subprocess.DEVNULL, capture_output=True)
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
}

struct Fixture {
    client: UgosClient,
    runtime: tokio::runtime::Runtime,
}

impl Fixture {
    fn isolated(test: &str, cases: fn(&Self)) -> Result<()> {
        let Ok(port) = env::var("UGOS_SERVICE_TEST_PORT") else {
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
                .arg(format!("commands::fileserver::service_tests::{test}"))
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
    fn invoke(
        &self,
        args: &str,
        steps: &[(&str, Value)],
        format: &str,
        error: Option<&str>,
    ) -> (String, Vec<Request>) {
        let cli = Cli::try_parse_from(
            ["ugos", "-o", format]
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
        let mut out = Vec::new();
        let result = self.runtime.block_on(crate::commands::run(
            &self.client,
            &cli.command,
            cli.output,
            &mut out,
        ));
        let requests: Vec<Request> =
            serde_json::from_slice(&fs::read("requests").unwrap()).unwrap();
        let routes: Vec<_> = requests.iter().map(|r| r.route.as_str()).collect();
        assert_eq!(
            routes,
            steps.iter().map(|s| s.0).collect::<Vec<_>>(),
            "{args}: {result:?}"
        );
        let text = String::from_utf8(out).unwrap();
        if let Some(expected) = error {
            assert!(text.is_empty(), "{args}: {text}");
            let message = result.unwrap_err().to_string();
            assert!(message.contains(expected), "{args}: {message}");
        } else {
            assert!(result.is_ok(), "{args}: {result:?}");
            assert!(!text.contains("offline-session"));
            assert!(!text.contains("fixture-password"));
        }
        (text, requests)
    }

    #[track_caller]
    fn json(&self, args: &str, steps: &[(&str, Value)]) -> Value {
        serde_json::from_str(&self.invoke(args, steps, "json", None).0).unwrap()
    }

    #[track_caller]
    fn table(&self, args: &str, steps: &[(&str, Value)], markers: &[&str]) {
        let text = self.invoke(args, steps, "table", None).0;
        for marker in markers {
            assert!(text.contains(marker), "{args}: {text}");
        }
    }

    #[track_caller]
    fn fails(&self, args: &str, steps: &[(&str, Value)], error: &str) {
        let _ = self.invoke(args, steps, "json", Some(error));
    }
}

#[test]
fn account_reads_and_validation() -> Result<()> {
    Fixture::isolated("account_reads_and_validation", |f| {
        let me = json!({"username":"alex","uid":42});
        let users = ("GET user/list", json!({"list":[me]}));
        let current = ("GET user/current/user", me);
        f.table("user list", std::slice::from_ref(&users), &["alex"]);
        assert_eq!(
            f.json("user list", std::slice::from_ref(&users))[0]["uid"],
            42
        );
        f.table("user me", std::slice::from_ref(&current), &["alex"]);
        assert_eq!(
            f.json("user me", &[current]),
            f.json("user show alex", &[users])
        );
        f.fails("user update alex", &[], "nothing to change");
        f.fails("user create alex", &[], "no new password");
        let preview = f.json(
            "user create alex --dry-run --role admin --no-home-dir --deny-password-change",
            &[],
        );
        assert_eq!(preview["username"], "alex");
        assert_eq!(preview["password"], "<password>");
    })
}

#[test]
fn file_services() -> Result<()> {
    Fixture::isolated("file_services", |f| {
        for service in ["smb", "rsync", "nfs", "ftp", "webdav"] {
            let path = format!("GET file/{service}/config");
            let config = json!({"status":false,"port":1234});
            for action in ["status", "stop"] {
                assert_eq!(
                    f.json(&format!("{service} {action}"), &[(&path, config.clone())]),
                    config
                );
            }
            let settings = f.json(&format!("{service} settings"), &[]);
            assert!(settings[0].is_object(), "{service}: {settings}");
            for action in ["set", "start"] {
                f.fails(&format!("{service} {action} invalid"), &[], "alias=value");
            }
        }
        let smb = ("GET file/smb/config", json!({"status":true}));
        let advanced = (
            "GET file/advanced/config",
            json!({"enableBonjourService":true}),
        );
        assert_eq!(
            f.json("smb discovery", std::slice::from_ref(&advanced))["enableBonjourService"],
            true
        );
        f.table(
            "smb discovery",
            std::slice::from_ref(&advanced),
            &["Bonjour"],
        );
        f.table("smb status", &[smb.clone(), advanced.clone()], &["Bonjour"]);
        f.fails("smb stop", &[smb.clone(), advanced], "--force");
        let after = json!({"status":false});
        assert_eq!(
            f.json(
                "smb stop --force",
                &[
                    smb,
                    ("POST file/smb/stop", json!({})),
                    ("GET file/smb/config", after.clone())
                ]
            ),
            after
        );
        f.fails("smb clear-cache", &[], "--force");
    })
}

#[test]
fn share_reads() -> Result<()> {
    Fixture::isolated("share_reads", |f| {
        let entry = json!({"id":33,"name":"docs","path":"/vol/docs"});
        let shares = ("GET filemgr/getShareList", json!({"result":[entry]}));
        f.table("share list", std::slice::from_ref(&shares), &["docs"]);
        assert_eq!(
            f.json("share list", std::slice::from_ref(&shares))[0]["id"],
            33
        );
        let show = [shares, ("GET filemgr/getShareFolderInfo", entry)];
        f.table("share show docs", &show, &["docs"]);
        let (out, req) = f.invoke("share show 33", &show, "json", None);
        assert_eq!(req[1].query["id"], "33");
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["name"], "docs");
        f.fails("share update docs", &[], "nothing to change");
    })
}

#[test]
fn password_policy() -> Result<()> {
    Fixture::isolated("password_policy", |f| {
        let path = "GET user/config/global";
        let old = json!({"min_length":10,"disable_common_pwd":true});
        let next = json!({"min_length":12,"must_contain_num":true,"disable_common_pwd":true});
        assert_eq!(
            f.json("user password-rules", &[(path, old.clone())])["min_length"],
            10
        );
        f.fails(
            "user password-rules --min-length 5",
            &[(path, old.clone())],
            "6 to 127",
        );
        let mut steps = [
            (path, old.clone()),
            ("POST user/config/global", json!({})),
            (path, next),
        ];
        let args = "user password-rules --min-length 12 --digit on";
        let (out, req) = f.invoke(args, &steps, "json", None);
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), req[1].body);
        assert_eq!(req[1].body["disable_common_pwd"], true);
        steps[2].1 = old;
        f.fails(args, &steps, "UGOS said yes");
        let expiry = (
            "GET user/config/password",
            json!({"max_days":90,"warn_age":7}),
        );
        assert_eq!(
            f.json("user password-expiry", std::slice::from_ref(&expiry))["max_days"],
            90
        );
        f.fails(
            "user password-expiry --enable on --force-change on",
            &[expiry],
            "--force",
        );
    })
}

#[test]
fn second_factor_and_invites() -> Result<()> {
    Fixture::isolated("second_factor_and_invites", |f| {
        for (status, label) in [(0, "off"), (1, "on")] {
            f.table(
                "user otp-status",
                &[("GET otp/status", json!({"status":status}))],
                &[label],
            );
        }
        f.fails(
            "user otp-enable",
            &[("GET otp/status", json!({"status":1}))],
            "already has",
        );
        f.table(
            "user avatars",
            &[("GET user/headpic/list", json!({"list":["cat","fish"]}))],
            &["cat\nfish"],
        );
        let me = ("GET user/current/user", json!({"uid":42,"username":"alex"}));
        f.fails("user invite enable", std::slice::from_ref(&me), "--force");
        f.table(
            "user invite status",
            &[
                me.clone(),
                ("GET user/invite/state/42", json!({"result":""})),
            ],
            &["off"],
        );
        for (action, path) in [
            ("requests", "GET user/invite/list"),
            ("processed", "GET user/invite/agree/list"),
        ] {
            assert_eq!(
                f.json(
                    &format!("user invite {action}"),
                    &[me.clone(), (path, json!({"result":[]}))]
                ),
                json!([])
            );
        }
    })
}

#[test]
fn recycle_settings_and_plans() -> Result<()> {
    Fixture::isolated("recycle_settings_and_plans", |f| {
        let get = (
            "GET filemgr/getRecycleConf",
            json!({"desktop_recycle":true,"dir_recycle":false}),
        );
        let set = ("POST filemgr/setRecycleConf", json!({}));
        assert_eq!(f.json("recycle status", std::slice::from_ref(&get)), get.1);
        let (_, req) = f.invoke(
            "recycle config --desktop on --folder off",
            &[set.clone(), set, get],
            "json",
            None,
        );
        assert_eq!(req[0].body, json!({"desktop_recycle":true}));
        assert_eq!(req[1].body, json!({"dir_recycle":false}));
        f.table(
            "recycle list",
            &[(
                "GET v2/filemgr/getRecycleList",
                json!({"recycle_shares":[{"name":"docs"}],"recycle_users":[{"name":"alex"}]}),
            )],
            &["docs", "alex"],
        );
        assert_eq!(
            f.json(
                "recycle plan list",
                &[("GET filemgr/taskPlanList", json!({"result":[]}))]
            ),
            json!([])
        );
        f.fails("recycle plan add --all", &[], "--retention-days");
    })
}

#[test]
fn recycle_content() -> Result<()> {
    Fixture::isolated("recycle_content", |f| {
        for (root, id) in [("personal", 2), ("common", 3), ("users", 4)] {
            let args = format!("recycle empty --root {root}");
            f.fails(&args, &[], "--force");
            let (out, req) = f.invoke(
                &format!("{args} --force"),
                &[("POST filemgr/emptyRecycleBin", json!({}))],
                "table",
                None,
            );
            assert!(out.contains("Emptying started"));
            assert_eq!(req[0].body, json!({"paths":[],"root_type":id}));
        }
        let (_, req) = f.invoke(
            "recycle restore /vol/#recycle/a /vol/#recycle/b",
            &[("POST filemgr/restoreRecycle", json!({}))],
            "table",
            None,
        );
        assert_eq!(
            req[0].body,
            json!({"paths":["/vol/#recycle/a","/vol/#recycle/b"]})
        );
        f.fails("recycle delete /vol/#recycle/a", &[], "--force");
        for action in ["delete --force", "restore", "empty --force"] {
            f.fails(
                &format!("recycle {action} /vol/#recycle/a /vol/#recycle-copy/b"),
                &[],
                "not inside a recycle bin",
            );
        }
    })
}

#[test]
fn account_edits() -> Result<()> {
    Fixture::isolated("account_edits", |f| {
        let user = json!({"username":"alex","uid":42});
        let list = "GET user/list";
        let old = json!({"list":[user]});
        f.fails(
            "user update alex --disable",
            &[(list, old.clone()), ("GET user/current/user", user)],
            "this is the account",
        );
        let mut steps = [
            (list, old.clone()),
            ("POST user/edit", json!({})),
            (
                list,
                json!({"list":[{"username":"alex","uid":42,"description":"writer"}]}),
            ),
        ];
        let args = "user update alex --description writer";
        let (_, req) = f.invoke(args, &steps, "table", None);
        assert_eq!(req[1].body["description"], "writer");
        assert_eq!(req[1].body["uid"], 42);
        steps[2].1 = old;
        f.fails(args, &steps, "accepted the request");
    })
}

#[test]
fn share_edits() -> Result<()> {
    Fixture::isolated("share_edits", |f| {
        let before = json!({"id":33,"name":"docs","quota":5,"unit":1,"volume":"vol"});
        let info = "GET filemgr/getShareFolderInfo";
        let mut steps = [
            ("GET filemgr/getShareList", json!({"result":[before]})),
            (info, before.clone()),
            ("POST filemgr/updateShareFolderInfo", json!({})),
            (
                info,
                json!({"id":33,"name":"docs","quota":0,"unit":1,"volume":"vol","network_places_hide":true}),
            ),
        ];
        let args = "share update docs --no-quota --hide-in-network";
        let (out, req) = f.invoke(args, &steps, "table", None);
        assert!(out.contains("Updated share 'docs'"));
        let body = &req[2].body["set_share_folder_info"];
        assert_eq!(body["quota"], 0);
        assert_eq!(body["network_places_hide"], true);
        assert_eq!(body["volume"], "vol");
        steps[3].1 = before;
        f.fails(args, &steps, "accepted the request");
    })
}

#[test]
fn plan_targets_and_removal() -> Result<()> {
    Fixture::isolated("plan_targets_and_removal", |f| {
        let (out, req) = f.invoke(
            "recycle plan choices",
            &[(
                "GET filemgr/shares",
                json!({"share":[{"name":"docs","id":7}],"user":[{"name":"alex","id":3}]}),
            )],
            "table",
            None,
        );
        assert!(out.contains("alex") && out.contains("docs"));
        assert_eq!(
            req[0].query,
            json!({"is_dynamic":"false","is_timer":"false"})
        );
        let path = "GET filemgr/taskPlanList";
        let empty = (path, json!({"result":[]}));
        let args = "recycle plan remove 7";
        f.fails(args, std::slice::from_ref(&empty), "no plan 7");
        let (out, req) = f.invoke(
            args,
            &[
                (path, json!({"result":[{"id":7}]})),
                ("DELETE filemgr/rmPlan", json!({})),
                empty,
            ],
            "table",
            None,
        );
        assert!(out.contains("plan 7 is deleted"));
        assert_eq!(req[1].query["id"], "7");
    })
}

#[test]
fn invite_switch_and_otp_disable() -> Result<()> {
    Fixture::isolated("invite_switch_and_otp_disable", |f| {
        let me = json!({"uid":42,"username":"alex"});
        let current = ("GET user/current/user", me.clone());
        let switch = ("POST user/invite/switch", json!({}));
        let state = "GET user/invite/state/42";
        for (action, on, code) in [
            ("enable --force", true, "test-code"),
            ("disable", false, ""),
        ] {
            let (out, req) = f.invoke(
                &format!("user invite {action}"),
                &[
                    current.clone(),
                    switch.clone(),
                    (state, json!({"result":code})),
                ],
                "table",
                None,
            );
            assert!(out.contains(if on { "test-code" } else { "off" }));
            assert_eq!(req[1].body, json!({"uid":42,"enabled":on}));
        }
        let users = ("GET user/list", json!({"list":[me]}));
        f.fails(
            "user otp-disable alex",
            std::slice::from_ref(&users),
            "--force",
        );
        let (out, req) = f.invoke(
            "user otp-disable alex --force",
            &[users, ("POST otp/disable", json!({}))],
            "table",
            None,
        );
        assert!(out.contains("alex is off"));
        assert_eq!(req[1].body, json!({"uid":42}));
    })
}
