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
    os.environ['UGOS_TEST_PORT'] = str(server.server_address[1])
    data = b'fixture-password\n' if sys.argv[2].endswith('docker_mirrors') else b'https://example.invalid/private\r\nhttps://example.invalid/rejected\n'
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
}

struct Fixture {
    client: UgosClient,
    runtime: tokio::runtime::Runtime,
}

impl Fixture {
    fn isolated(test: &str, cases: fn(&Self)) -> Result<()> {
        let Ok(port) = env::var("UGOS_TEST_PORT") else {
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
                .arg(format!("commands::dispatch_tests::{test}"))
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
        let result =
            self.runtime
                .block_on(super::run(&self.client, &cli.command, cli.output, &mut out));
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
    fn success(&self, args: &str, steps: &[(&str, Value)], message: &str) -> Vec<Request> {
        let (text, requests) = self.invoke(args, steps, "json", None);
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({"status":"ok","message":message}),
            "{args}"
        );
        requests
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

fn inventory() -> (&'static str, Value) {
    (
        "GET kvm/manager/ShowLocalVirtualList",
        json!({"result":[
            {"virName":"other","virDisplayName":"Other"},{"virName":"vm1","virDisplayName":"Lab"}
        ]}),
    )
}

#[test]
fn vm_writes() -> Result<()> {
    Fixture::isolated("vm_writes", |f| {
        for (args, endpoint, message) in [
            ("vm start Lab", "PowerOn", "Started Lab"),
            ("vm stop Lab", "Shutdown", "Stopped Lab"),
            ("vm stop Lab --force", "ForcedShutdown", "Stopped Lab"),
            ("vm reboot Lab", "Reboot", "Rebooted Lab"),
            ("vm reboot Lab --force", "ForcedRestart", "Rebooted Lab"),
            ("vm delete Lab", "DeleteVirtualMachine", "Deleted Lab"),
        ] {
            let route = format!("GET kvm/manager/{endpoint}");
            let requests = f.success(
                args,
                &[inventory(), (&route, json!({"result":""}))],
                message,
            );
            assert_eq!(requests[1].query["name"], "vm1");
            if endpoint != "Reboot" {
                assert_eq!(requests[1].query["virtualMachineDisplayName"], "Lab");
            }
        }
        f.fails("vm stop Missing", &[inventory()], "not found: Missing");
        f.fails(
            "vm delete Lab",
            &[
                inventory(),
                ("GET kvm/manager/DeleteVirtualMachine", Value::Null),
            ],
            "4321",
        );
        let _ = f.success(
            "vm snapshot create Lab",
            &[
                inventory(),
                (
                    "GET kvm/manager/GenerateSnapshot",
                    json!({"snapshotDisplayName":"point"}),
                ),
            ],
            "Created snapshot point",
        );
        let requests = f.success(
            "vm snapshot revert Lab s1 --snapshot-first",
            &[
                inventory(),
                ("GET kvm/manager/RevertSnapshot", json!({"result":""})),
            ],
            "Reverted to snapshot s1",
        );
        assert_eq!(
            requests[1].query,
            json!({"virtualMachineName":"vm1","snapshotName":"s1","createSnapshot":"true"})
        );
        let snaps = (
            "GET kvm/manager/ShowListSnapshot",
            json!({"result":[{"name":"s1","displayName":"point"}]}),
        );
        let requests = f.success(
            "vm snapshot describe Lab s1 saved",
            &[
                inventory(),
                snaps.clone(),
                ("POST kvm/manager/EditSnapshot", json!({"result":""})),
            ],
            "Described snapshot s1",
        );
        assert_eq!(requests[2].body, json!({"name":"s1","description":"saved"}));
        let requests = f.success(
            "vm snapshot delete Lab s1",
            &[
                inventory(),
                snaps,
                ("GET kvm/manager/DeleteSnapshot", json!({"result":""})),
            ],
            "Deleted snapshot s1",
        );
        assert_eq!(requests[2].query["virtualMachineDisplayName"], "point");
        f.table(
            "vm log list --page 2",
            &[(
                "POST kvm/logs/PageSearchLogs",
                json!({"list":[{"operator":"tester","content":"boot"}]}),
            )],
            &["tester", "boot"],
        );
    })
}

#[test]
fn vm_specs() -> Result<()> {
    Fixture::isolated("vm_specs", |f| {
        f.fails("vm create Lab", &[], "missing --cores");
        let create = "vm create Lab --cores 2 --memory 4g --disk 20g";
        let mut spec = f.json(&format!("{create} --dry-run"), &[]);
        assert_eq!(spec["core"]["value"], 2);
        assert_eq!(spec["virtualMachineDisplayName"], "Lab");
        let storage = (
            "GET kvm/storage/ShowStorageList",
            json!({"result":[{
                "name":"volume1","label":"SSD","health":1,"status":1,"totalCapacity":300,
                "availableCapacity":100,"uuid":"vol","path":"/volume1","filesystem":"btrfs"
            }]}),
        );
        let write = (
            "POST kvm/manager/CreateVirtualMachine",
            json!({"result":""}),
        );
        spec["storageUUID"] = json!("vol");
        for (list, message) in [
            (inventory(), "Created VM Lab (vm1)"),
            ((inventory().0, json!({"result":[]})), "Created VM Lab"),
        ] {
            let requests = f.success(create, &[storage.clone(), write.clone(), list], message);
            assert_eq!(requests[1].body, spec);
        }
        spec["virtualMachineName"] = json!("vm1");
        let detail = ("GET kvm/manager/ShowLocalVirtualMachine", spec.clone());
        let update = "vm update Lab --rename New --cores 3";
        let edited = f.json(
            &format!("{update} --dry-run"),
            &[inventory(), detail.clone()],
        );
        assert_eq!(edited["virtualMachineName"], "vm1");
        assert_eq!(edited["core"]["value"], 3);
        assert_eq!(edited["dists"], spec["dists"]);
        let requests = f.success(
            update,
            &[
                inventory(),
                detail,
                (
                    "POST kvm/manager/UpdateVirtualMachine",
                    json!({"result":""}),
                ),
            ],
            "Updated VM New",
        );
        assert_eq!(requests[2].body, edited);
        let parse = [("POST kvm/manager/ParseOvaFile", spec.clone())];
        assert_eq!(f.json("ova parse /vm.ova", &parse), spec);
        f.table("ova parse /vm.ova", &parse, &["Lab", "volume1"]);
        let requests = f.success(
            "ova export Lab volume1 vol /vm.ova",
            &[
                inventory(),
                ("POST kvm/manager/ExportOVA", json!({"result":""})),
            ],
            "Exported Lab to /vm.ova",
        );
        assert_eq!(requests[1].body["virtualName"], "vm1");
    })
}

#[test]
fn files() -> Result<()> {
    Fixture::isolated("files", |f| {
        let list = [(
            "POST v2/filemgr/getDirFileListV2",
            json!({"right_files":{"files":[{"name":"note","size":7}]}}),
        )];
        assert_eq!(f.json("fs ls /docs", &list)[0]["size"], 7);
        f.table("fs ls /docs", &list, &["note"]);
        for (args, route, msg) in [
            (
                "fs mkdir /docs",
                "POST v2/filemgr/createFolder",
                "Created /docs",
            ),
            (
                "fs rm /a /b",
                "POST v2/filemgr/delPaths",
                "Deleted 2 entries to the recycle bin",
            ),
            (
                "fs rm /a --forever",
                "POST v2/filemgr/delPaths",
                "Deleted 1 entries permanently",
            ),
            ("fs mv /a b", "POST v2/filemgr/rename", "Renamed to b"),
        ] {
            let calls = f.success(args, &[(route, json!({}))], msg);
            assert!(calls[0].body["encrypt_req_body"].is_string());
        }
        f.fails(
            "fs mkdir /docs",
            &[("POST v2/filemgr/createFolder", Value::Null)],
            "4321",
        );
        let download = [("GET filemgr/downloadFile", json!("payload"))];
        f.table("fs get /docs/note", &download, &["Wrote note (7 bytes)"]);
        assert_eq!(fs::read("note").unwrap(), b"payload");
        let calls = f.success("fs get /docs/note copy", &download, "Wrote copy (7 bytes)");
        assert_eq!(calls[0].query["paths"], "/docs/note");
        let upload = [
            ("POST filemgr/fileUpload", json!({})),
            ("POST filemgr/fileUploadV2", json!({"result":"/dest/note2"})),
        ];
        let calls = f.success("fs put note /dest", &upload, "Uploaded to /dest/note2");
        assert_eq!(calls[1].body, "payload");
        f.table("fs put copy /dest", &upload, &["Uploaded to /dest/note2"]);
        f.fails(
            "fs put copy /dest",
            &[("POST filemgr/fileUpload", Value::Null)],
            "handshake rejected",
        );
    })
}

#[test]
fn folder_snapshots() -> Result<()> {
    Fixture::isolated("folder_snapshots", |f| {
        let home = (
            "GET snapshot/folder/home",
            json!({"folders":[{"id":2,"folder_name":"Private"}]}),
        );
        let share = (
            "GET snapshot/folder/share",
            json!({"folders":[{"id":9,"folder_name":"Docs"}]}),
        );
        let folders = [home.clone(), share.clone()];
        let rows = f.json("snapshot folders", &folders);
        assert_eq!(rows[0]["id"], 2);
        assert_eq!(rows[1]["id"], 9);
        f.table("snapshot folders", &folders, &["Private", "Docs"]);
        let list = [
            share.clone(),
            home.clone(),
            (
                "GET snapshot/snapshot",
                json!({"list":[{"id":5,"name":"daily","desc":"before"}]}),
            ),
        ];
        assert_eq!(f.json("snapshot list Private", &list)[0]["desc"], "before");
        f.table("snapshot list Private", &list, &["daily"]);
        f.fails(
            "snapshot list Missing",
            &[share.clone(), home],
            "not found: Missing",
        );
        f.fails("snapshot rm Docs", &[], "no snapshot ids");
        for (args, route, message, fields) in [
            (
                "snapshot create Docs --lock --desc first",
                "POST snapshot/snapshot",
                "Snapshot of 'Docs' created",
                json!({"desc":"first","is_locked":true}),
            ),
            (
                "snapshot edit Docs 5 --desc next",
                "PUT snapshot/snapshot",
                "Snapshot 5 updated",
                json!({"snapshot_id":5,"desc":"next","is_locked":false}),
            ),
            (
                "snapshot rm Docs 5 6",
                "DELETE snapshot/snapshot",
                "Deleted 2 snapshot(s)",
                json!({"snapshot_ids":[5,6]}),
            ),
            (
                "snapshot clone Docs 5 Copy",
                "POST snapshot/snapshot/clone",
                "Snapshot 5 cloned to 'Copy'",
                json!({"snapshot_id":5,"new_name":"Copy"}),
            ),
        ] {
            let (text, requests) =
                f.invoke(args, &[share.clone(), (route, json!({}))], "table", None);
            assert_eq!(text.trim(), message);
            let mut expected = fields;
            expected["folder_type"] = json!("share");
            expected["folder_id"] = json!(9);
            assert_eq!(requests[1].body, expected);
        }
    })
}

#[test]
fn downloads() -> Result<()> {
    Fixture::isolated("downloads", |f| {
        let active = (
            "GET downloadCenter/download/getListV3",
            json!({"result":[{"id":1,"download_file_name":"running.iso"}]}),
        );
        let completed = "GET downloadCenter/complete/getListV2";
        let list = [
            active.clone(),
            (
                completed,
                json!({"result":[{"id":8,"download_file_name":"finished.iso"}]}),
            ),
        ];
        let rows = f.json("download list", &list);
        assert_eq!(rows[0]["id"], 1);
        assert_eq!(rows[1]["id"], 8);
        f.table("download list", &list, &["running.iso", "finished.iso"]);
        f.fails("download list", &[active, (completed, Value::Null)], "4321");
        let add = "POST downloadCenter/download/add";
        let calls = f.success(
            "download add --url-stdin --dir /dest",
            &[(add, json!({}))],
            "Download queued",
        );
        assert!(
            calls[0]
                .body
                .as_str()
                .unwrap()
                .contains("https://example.invalid/private")
        );
        f.fails(
            "download add --url-stdin --dir /dest",
            &[(add, Value::Null)],
            "UGOS did not confirm the download",
        );
        f.fails("download add --url-stdin", &[], "requires a URL");
        let calls = f.success(
            "download add https://example.invalid/a",
            &[
                (
                    "GET downloadCenter/download/getPath",
                    json!({"path":"/incoming"}),
                ),
                (add, json!({})),
            ],
            "Queued https://example.invalid/a",
        );
        assert!(calls[1].body.as_str().unwrap().contains("/incoming"));
        for (status, msg) in [(0, "can be downloaded"), (9, "was rejected (status 9)")] {
            let _ = f.success(
                "download check https://example.invalid/a",
                &[(
                    "POST downloadCenter/download/checkLinks",
                    json!({"status":status}),
                )],
                &format!("https://example.invalid/a {msg}"),
            );
        }
        let _ = f.success(
            "download rm 8 --delete-file",
            &[("DELETE downloadCenter/download/deleteTask", json!({}))],
            "Removed task 8",
        );
    })
}

#[test]
fn docker_containers() -> Result<()> {
    Fixture::isolated("docker_containers", |f| {
        let overview = [(
            "GET docker/view/ObtainOverviewInfo",
            json!({
                "containerCount":7,"runContainerCount":3,"imageCount":14,"memoryUsed":1_073_741_824,
                "totalMemory":4_294_967_296_u64,"containerMemory":0,"cpuUsed":23,"containerCpuUsed":8,"status":true
            }),
        )];
        f.table(
            "docker overview",
            &overview,
            &[
                "7 (3 running)",
                "14",
                "23% (containers: 8%)",
                "Engine",
                "running",
            ],
        );
        assert_eq!(
            f.json("docker overview", &overview)["totalMemory"],
            4_294_967_296_u64
        );
        let _ = f.success(
            "docker status",
            &[("GET docker/view/GetEngineStatus", json!({"result":"ready"}))],
            "Docker engine: ready",
        );
        f.table(
            "docker ps --page 2",
            &[
                (
                    "POST docker/container/ContainerListV2",
                    json!({"result":[{"containerId":"c1","name":"worker"}]}),
                ),
                (
                    "POST docker/container/ShowContainerDetailListV2",
                    json!({"result":[]}),
                ),
            ],
            &["worker"],
        );
        assert_eq!(
            f.json(
                "docker show c1",
                &[(
                    "GET docker/container/GetContainerById",
                    json!({"containerName":"worker"})
                )]
            )["containerName"],
            "worker"
        );
    })
}

#[test]
fn docker_container_writes() -> Result<()> {
    Fixture::isolated("docker_container_writes", |f| {
        for (action, endpoint, msg) in [
            ("start", "StartContainer", "Started"),
            ("stop", "StopContainer", "Stopped"),
            ("restart", "RestartContainer", "Restarted"),
            ("kill", "ContainerKill", "Killed"),
        ] {
            let requests = f.success(
                &format!("docker {action} c1"),
                &[(&format!("GET docker/container/{endpoint}"), json!({}))],
                &format!("{msg} c1"),
            );
            assert_eq!(requests[0].query["containerId"], "c1");
        }
        for (args, route, msg, body) in [
            (
                "docker rm c1",
                "POST docker/container/RemoveContainer",
                "Removed c1",
                json!({"containerId":"c1"}),
            ),
            (
                "docker clone c1 test",
                "POST docker/container/CloneContainer",
                "Cloned c1 as test",
                json!({"containerId":"c1","containerName":"test"}),
            ),
            (
                "docker batch stop c1 c2",
                "POST docker/container/BatchOperateContainer",
                "stop 2 containers",
                json!({"operate":"stop","containerIds":["c1","c2"]}),
            ),
        ] {
            assert_eq!(f.success(args, &[(route, json!({}))], msg)[0].body, body);
        }
        let route = "POST docker/container/CreateContainer";
        let args = "docker create worker --image app:v2 -p 8080:80 -e MODE=test -v /data:/mnt --memory 64m --cpus 0.5";
        let calls = f.success(args, &[(route, json!({}))], "Created container worker");
        let spec = &calls[0].body;
        assert_eq!(spec["containerName"], "worker");
        assert_eq!(spec["cpuLimit"], 50);
        assert_eq!(spec["memLimit"], 67_108_864);
        assert_eq!(spec["environmentVariables"][0]["price"], "test");
        f.fails(args, &[(route, Value::Null)], "4321");
        f.fails(
            "docker create worker --image app -p bad",
            &[],
            "invalid port mapping",
        );
    })
}

#[test]
fn docker_images() -> Result<()> {
    Fixture::isolated("docker_images", |f| {
        let page = "POST docker/image/ShowLocalImageV2";
        let images = json!({"result":[{"imageId":"abc123","imageName":"worker","imageVersion":"v2","status":1}]});
        f.table(
            "docker images",
            &[
                (page, images.clone()),
                ("POST docker/image/QueryAllContaners", json!({"result":[]})),
            ],
            &["worker"],
        );
        f.table(
            "docker search worker",
            &[("GET docker/image/SearchImage", images.clone())],
            &["worker"],
        );
        let calls = f.success(
            "docker rmi worker:v2",
            &[
                (page, images),
                ("POST docker/image/BatchDeleteImage", json!({})),
                (page, json!({"result":[]})),
            ],
            "Deleted image worker:v2 (abc123)",
        );
        assert_eq!(calls[1].body["imageIds"][0]["id"], "abc123");
        for (args, route, msg, body) in [
            (
                "docker pull worker --tag v2",
                "POST docker/image/DownloadImage",
                "Pulling worker:v2",
                json!({"name":"worker","version":"v2"}),
            ),
            (
                "docker export abc /a.tar",
                "POST docker/image/ImageExport",
                "Exporting image abc to /a.tar",
                json!({"id":"abc","path":"/a.tar"}),
            ),
            (
                "docker load-path /a.tar",
                "POST docker/image/LoadPath",
                "Loading image from /a.tar",
                json!({"path":"/a.tar"}),
            ),
            (
                "docker load-url https://example.invalid/a",
                "POST docker/image/LoadUrl",
                "Loading image from https://example.invalid/a",
                json!({"url":"https://example.invalid/a"}),
            ),
        ] {
            assert_eq!(f.success(args, &[(route, json!({}))], msg)[0].body, body);
        }
    })
}

#[test]
fn docker_mirrors() -> Result<()> {
    Fixture::isolated("docker_mirrors", |f| {
        let mirror = json!({"alias":"cache","address":"https://example.invalid"});
        let args = "docker mirror-add cache https://example.invalid";
        let route = "POST docker/view/AddMirrorSource";
        assert_eq!(
            f.success(args, &[(route, json!({}))], "Added mirror cache")[0].body,
            mirror
        );
        f.fails(
            &format!("{args} --registry-user fixture"),
            &[],
            "needs a password",
        );
        let calls = f.success(
            &format!("{args} --registry-user fixture --registry-password-stdin"),
            &[(route, json!({}))],
            "Added mirror cache",
        );
        assert_eq!(calls[0].body["userName"], "fixture");
        assert_eq!(calls[0].body["password"], "fixture-password");
        f.table(
            "docker mirrors",
            &[(
                "GET docker/view/ShowMirrorList",
                json!({"result":[{"id":2,"alias":"cache","address":"https://example.invalid"}]}),
            )],
            &["cache"],
        );
        for (args, route, msg) in [
            (
                "docker mirror-switch 2",
                "GET docker/view/SwitchMirrorSource",
                "Switched to mirror 2",
            ),
            (
                "docker mirror-delete 2",
                "GET docker/view/DeleteMirror",
                "Deleted mirror 2",
            ),
        ] {
            assert_eq!(
                f.success(args, &[(route, json!({}))], msg)[0].query["id"],
                "2"
            );
        }
    })
}

#[test]
fn docker_projects() -> Result<()> {
    Fixture::isolated("docker_projects", |f| {
        let project = json!({"name":"lab","path":"/apps/lab"});
        f.table(
            "docker project-ls",
            &[(
                "POST docker/compose/GetProjectListV3",
                json!({"list":[project]}),
            )],
            &["lab"],
        );
        assert_eq!(
            f.json(
                "docker project-show lab",
                &[("GET docker/compose/GetProjectInfoV2", project)]
            )["path"],
            "/apps/lab"
        );
        let containers = json!({"ids":["worker"]});
        assert_eq!(
            f.json(
                "docker compose lab",
                &[(
                    "GET docker/compose/ShowOfflineContainers",
                    containers.clone()
                )]
            ),
            containers
        );
        f.fails(
            "docker project-create lab --file missing",
            &[],
            "reading missing",
        );
        fs::write("compose.yml", "services: {}").unwrap();
        // A failed advisory check must not turn a successful write into an error.
        let warning = ("GET docker/network/ShowLocalList", Value::Null);
        let create = ("POST docker/compose/CreateProject", json!({}));
        let calls = f.success(
            "docker project-create lab --file compose.yml --run",
            &[
                (
                    "GET docker/compose/GetDockerSharedFolder",
                    json!({"result":"/apps/"}),
                ),
                create.clone(),
                warning.clone(),
            ],
            "Created project lab at /apps/lab",
        );
        assert_eq!(calls[1].body["projectPath"], "/apps/lab");
        assert_eq!(calls[1].body["runProject"], true);
        let calls = f.success(
            "docker project-create lab --file compose.yml --path /custom",
            &[create, warning.clone()],
            "Created project lab at /custom",
        );
        assert_eq!(calls[0].body["projectPath"], "/custom");
        let calls = f.success(
            "docker project-update lab --file compose.yml --pull",
            &[
                ("POST docker/compose/UpdateProject", json!({})),
                warning.clone(),
            ],
            "Updated project lab",
        );
        assert_eq!(calls[0].body["projectContent"], "services: {}");
        assert_eq!(calls[0].body["latestImages"], true);
        let _ = f.success(
            "docker project-start lab",
            &[("GET docker/compose/StartProject", json!({})), warning],
            "Started project lab",
        );
        let _ = f.success(
            "docker project-stop lab",
            &[("GET docker/compose/StopProject", json!({}))],
            "Stopped project lab",
        );
        let _ = f.success(
            "docker project-restart lab",
            &[("GET docker/compose/RestartProject", json!({}))],
            "Restarted project lab",
        );
        let calls = f.success(
            "docker project-rm lab --del-images",
            &[("POST docker/compose/DownProject", json!({}))],
            "Removed project lab",
        );
        assert_eq!(calls[0].body, json!({"projectName":"lab","delImages":true}));
    })
}

#[test]
fn docker_proxy() -> Result<()> {
    Fixture::isolated("docker_proxy", |f| {
        let proxy = json!({"enabled":false});
        assert_eq!(
            f.json(
                "docker proxy-get",
                &[("GET docker/view/GetHttpProxy", proxy.clone())]
            ),
            proxy
        );
        f.fails("docker proxy-set bad", &[], "invalid JSON");
        let calls = f.success(
            r#"docker proxy-set {"enabled":false}"#,
            &[("POST docker/view/SetHttpProxy", json!({}))],
            "Updated HTTP proxy",
        );
        assert_eq!(calls[0].body, proxy);
    })
}

#[test]
fn kvm_media_and_storage() -> Result<()> {
    Fixture::isolated("kvm_media_and_storage", |f| {
        let ok = json!({"result":""});
        let calls = f.success(
            "storage add pool uid",
            &[("POST kvm/storage/AddStorage", ok.clone())],
            "Added storage pool",
        );
        assert_eq!(
            calls[0].body,
            json!({"storageName":"pool","storageUUID":"uid"})
        );
        let calls = f.success(
            "storage delete pool uid",
            &[("GET kvm/storage/DeleteStorage", ok.clone())],
            "Deleted storage pool",
        );
        assert_eq!(calls[0].query, json!({"name":"pool","uuid":"uid"}));
        let calls = f.success(
            "image register /iso/lab.iso",
            &[("POST kvm/image/UploadPath", ok.clone())],
            "Registered lab",
        );
        assert_eq!(
            calls[0].body,
            json!({"path":"/iso/lab.iso","imageName":"lab","fileName":"lab.iso"})
        );
        let calls = f.success(
            "image delete lab.iso Lab",
            &[("GET kvm/image/DeleteImage", ok.clone())],
            "Deleted image Lab",
        );
        assert_eq!(
            calls[0].query,
            json!({"fileName":"lab.iso","imageName":"Lab"})
        );
        fs::write("lab.iso", "tiny fixture").unwrap();
        let upload = [
            ("GET kvm/image/ShowImageList", json!({"result":[]})),
            ("POST kvm/image/UploadUpk", ok),
        ];
        let calls = f.success("image upload lab.iso", &upload, "Uploaded lab (lab.iso)");
        assert!(calls[1].body.as_str().unwrap().contains("tiny fixture"));
        f.table(
            "image upload lab.iso --name Demo",
            &upload,
            &["Uploaded Demo (lab.iso)"],
        );
        let calls = f.success(
            "vnc generate Lab --source-url https://example.invalid",
            &[
                inventory(),
                (
                    "POST kvm/vnc/GenerateNoVNClink",
                    json!({"result":"fixture-link"}),
                ),
            ],
            "VNC link: fixture-link",
        );
        assert_eq!(calls[1].body["virName"], "vm1");
    })
}

#[test]
fn kvm_networks() -> Result<()> {
    Fixture::isolated("kvm_networks", |f| {
        let ok = json!({"result":""});
        let calls = f.success(
            "network create lab --interface fake0",
            &[("POST kvm/network/CreateNetwork", ok.clone())],
            "Created network lab",
        );
        let mut net = calls[0].body.clone();
        assert_eq!(net["networkName"], "lab");
        assert_eq!(net["mappingNetwork"], "fake0");
        net["networkUUID"] = json!("nid");
        let calls = f.success(
            "network update lab --interface fake1",
            &[
                ("GET kvm/network/GetNetworkByName", json!({"result":net})),
                ("POST kvm/network/UpdateNetwork", ok.clone()),
            ],
            "Updated network lab",
        );
        net["mappingNetwork"] = json!("fake1");
        assert_eq!(calls[1].body, net);
        let delete = "GET kvm/network/DeleteNetwork";
        f.fails(
            "network delete lab",
            &[
                (delete, Value::Null),
                ("GET kvm/network/CheckNetwork", json!({"result":["Lab"]})),
            ],
            "still attached to: Lab",
        );
        assert_eq!(
            f.success("network delete lab", &[(delete, ok)], "Deleted network lab")[0].query["name"],
            "lab"
        );
    })
}

#[test]
fn log_filters() -> Result<()> {
    Fixture::isolated("log_filters", |f| {
        let page = [(
            "GET log/query",
            json!({"log_list":[{"content":"copied","operator":"reader"}],"total":1}),
        )];
        let args = "log --transfer --oldest-first --operator reader --size 7 --page 2";
        let (out, calls) = f.invoke(args, &page, "json", None);
        assert_eq!(
            calls[0].query,
            json!({"page":"2","size":"7","operator":"reader","visualizer":"false","order":"up","log_type":"1"})
        );
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["total"], 1);
        f.table(args, &page, &["copied", "reader"]);
        f.fails("log --from invalid", &[], "YYYY-MM-DD");
    })
}
