//! Drive the actual MCP stdio endpoint without NAS credentials or a live guard.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout, Command};
use tokio::time::timeout;

struct Session {
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
    sequence: u64,
}

impl Session {
    async fn start(command: &mut Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut session = Self {
            child,
            lines,
            sequence: 0,
        };
        let params = json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "offline", "version": "1"}
        });
        let init = session.request("initialize", params).await;
        assert!(init["result"]["capabilities"]["tools"].is_object());
        session
            .write(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        session
    }

    async fn write(&mut self, msg: Value) {
        let input = self.child.stdin.as_mut().unwrap();
        let line = format!("{msg}\n");
        input.write_all(line.as_bytes()).await.unwrap();
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.sequence += 1;
        self.write(json!({
            "jsonrpc": "2.0", "id": self.sequence, "method": method, "params": params
        }))
        .await;
        timeout(Duration::from_secs(20), async {
            loop {
                let line = self.lines.next_line().await.unwrap().unwrap();
                let msg: Value = serde_json::from_str(&line).unwrap();
                assert!(!line.contains("fixture-secret"));
                if msg["id"] == self.sequence {
                    return msg;
                }
            }
        })
        .await
        .unwrap()
    }

    async fn call(&mut self, name: &str, args: Value) -> String {
        let params = json!({"name": name, "arguments": args});
        let msg = self.request("tools/call", params).await;
        msg["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn finish(mut self) {
        drop(self.child.stdin.take());
        let status = timeout(Duration::from_secs(10), self.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success());
    }
}

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ugos-mcp"));
    let _ = command.env_clear().env("PATH", "/usr/bin:/bin");
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        let _ = command.env("LLVM_PROFILE_FILE", profile);
    }
    command
}

#[tokio::test]
async fn direct_calls_require_an_unambiguous_target() {
    let mut command = binary();
    for (suffix, name) in [("_1", "east"), ("_2", "west")] {
        let _ = command
            .env(format!("UGOS_HOST{suffix}"), "127.0.0.1")
            .env(format!("UGOS_NAME{suffix}"), name)
            .env(format!("UGOS_USER{suffix}"), "fixture-secret-user")
            .env(format!("UGOS_PASSWORD{suffix}"), "fixture-secret-password");
    }
    let mut session = Session::start(&mut command).await;
    let targets = session.call("ugos_target_list", json!({})).await;
    let targets: Value = serde_json::from_str(&targets).unwrap();
    assert_eq!(targets[0]["name"], "east");
    assert_eq!(targets[1]["name"], "west");

    let list = session.call("ugos_vm_list", json!({})).await;
    assert!(list.contains("multiple targets configured"));
    for action in ["show", "start", "stop", "reboot", "delete"] {
        let name = format!("ugos_vm_{action}");
        let args = json!({"target": "missing", "name": "dev-1"});
        let output = session.call(&name, args).await;
        assert!(output.contains("unknown target 'missing'"), "{name}");
    }
    for name in ["ugos_vm_create", "ugos_vm_update"] {
        let output = session.call(name, json!({"spec": null})).await;
        assert!(output.starts_with("error parsing spec:"), "{name}");
    }
    session.finish().await;
}

// Capture exactly what crossed the process boundary. This fixture reports a
// guard decision but never performs a VM operation or verifies a real grant.
const GUARD: &str = r#"
set -eu
IFS= read -r line
printf '%s\n' "$line" >> requests
id=$(printf '%s' "$line" | sed 's/.*"request_id":"\([^"]*\)".*/\1/')
case "$line" in
  *vm.retire*|*vm.revert*)
    body='"status":"refused","refusal":{"code":"unmanaged","message":"unmanaged guest"}' ;;
  *)
    body='"status":"ok","result":{"id":"dev-1"}' ;;
esac
printf '{"schema":1,"request_id":"%s",%s,"receipt":"test-receipt"}\n' "$id" "$body"
"#;

#[tokio::test]
async fn guarded_dispatch_checks_inputs_and_preserves_decisions() {
    let dir = std::env::temp_dir().join(format!("ugos-dispatch-{}", std::process::id()));
    tokio::fs::create_dir(&dir).await.unwrap();
    tokio::fs::write(dir.join("guard.sh"), GUARD).await.unwrap();
    let log = dir.join("requests");
    let mut command = binary();
    let _ = command
        .current_dir(&dir)
        .env("UGOS_GUARD_COMMAND", "/bin/sh guard.sh");
    let mut session = Session::start(&mut command).await;
    let catalog = session.request("tools/list", json!({})).await;
    let tools = catalog["result"]["tools"].as_array().unwrap();
    assert_ne!(tools.as_slice(), [] as [Value; 0]);
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(name.starts_with("ugos_guard_"));
    }

    for args in [
        json!({"id": "../other"}),
        json!({"id": "dev-1", "grant": "fixture-secret invalid"}),
    ] {
        let output = session.call("ugos_guard_vm_retire", args).await;
        assert!(output.contains("invalid_request"));
    }
    let forged = json!({
        "name": "ugos_guard_vm_retire",
        "arguments": {"id": "dev-1", "owner": "other"}
    });
    let response = session.request("tools/call", forged).await;
    assert!(response["error"].is_object() || response["result"]["isError"] == true);
    assert!(!tokio::fs::try_exists(&log).await.unwrap());

    let cases = [
        ("create", json!({"id": "dev-1", "template": "base"})),
        ("start", json!({"id": "dev-1"})),
        ("stop", json!({"id": "dev-1", "force": true})),
        ("snapshot", json!({"id": "dev-1"})),
        ("revert", json!({"id": "dev-1", "snapshot": "clean"})),
        ("retire", json!({"id": "dev-1", "grant": "fixture-secret"})),
    ];
    let mut ids = std::collections::HashSet::new();
    for (index, (action, args)) in cases.into_iter().enumerate() {
        let tool = format!("ugos_guard_vm_{action}");
        let expected = ugos_mcp::guard::request_for_tool(&tool, args.clone()).unwrap();
        let output = session.call(&tool, args).await;
        let answer: Value = serde_json::from_str(&output).unwrap();
        let log_text = tokio::fs::read_to_string(&log).await.unwrap();
        assert_eq!(log_text.lines().count(), index + 1);
        let line = log_text.lines().next_back().unwrap();
        let actual = ugos_guard::Request::from_json(line).unwrap();
        assert_eq!(actual.resource.id.as_str(), "dev-1");
        assert_eq!(actual.op.name(), format!("vm.{action}"));
        assert_eq!(actual.resource, expected.resource);
        assert_eq!(actual.op, expected.op);
        assert_eq!(actual.grant, expected.grant);
        assert_eq!(answer["request_id"], actual.request_id.as_str());
        assert!(ids.insert(actual.request_id));
        assert_eq!(answer["receipt"], "test-receipt");
        if matches!(action, "revert" | "retire") {
            assert_eq!(answer["status"], "refused");
            assert_eq!(answer["refusal"]["code"], "unmanaged");
        } else {
            assert_eq!(answer["status"], "ok");
            assert_eq!(answer["result"]["id"], "dev-1");
        }
    }
    session.finish().await;
    tokio::fs::remove_dir_all(dir).await.unwrap();
}
