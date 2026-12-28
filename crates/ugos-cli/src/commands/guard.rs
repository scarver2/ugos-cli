//! `ugos-cli guard`: build a request, send it to the guard, show the answer.
//!
//! This process authorizes nothing. It types the input (an id that is not
//! canonical never leaves here), builds the request with the shared
//! `ugos_guard::client` builder the MCP server also uses, and reports what
//! the guard said. The refusal code is shown verbatim and sets the exit
//! status.

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ugos_guard::action::{
    ComposeCreate, ComposeLogs, ComposeUpdate, InventoryList, VmCreate, VmRevert, VmStop,
};
use ugos_guard::client::{self, Operation};
use ugos_guard::id::CanonicalId;
use ugos_guard::transport::GuardCommand;
use ugos_guard::{Action, Request, ResourceKind};

use crate::cli::{
    GuardAction, GuardArgs, GuardComposeAction, GuardKind, GuardVmAction, OutputFormat,
};

/// Largest request file read, the same bound the guard applies.
const MAX_REQUEST: u64 = 64 * 1024;

fn vm(id: &str, op: Action) -> Result<Operation> {
    Ok(Operation::on(ResourceKind::Vm, id, op)?)
}

fn compose(id: &str, op: Action) -> Result<Operation> {
    Ok(Operation::on(ResourceKind::ComposeProject, id, op)?)
}

fn canonical(raw: &str) -> Result<CanonicalId> {
    Ok(CanonicalId::parse(raw)?)
}

/// `name=port` pairs, each name canonical and each port a number.
fn parse_ports(raw: &[String]) -> Result<std::collections::BTreeMap<CanonicalId, u16>> {
    let mut ports = std::collections::BTreeMap::new();
    for pair in raw {
        let Some((name, port)) = pair.split_once('=') else {
            anyhow::bail!("--publish takes NAME=PORT, not {pair:?}");
        };
        let port: u16 = port
            .parse()
            .map_err(|_| anyhow::anyhow!("--publish {name}: {port:?} is not a port number"))?;
        if ports.insert(canonical(name)?, port).is_some() {
            anyhow::bail!("--publish {name} is given twice");
        }
    }
    Ok(ports)
}

/// The operation a typed `ugos-cli guard` action stands for. `None` for
/// `request`, which carries a whole request instead.
///
/// # Errors
///
/// Refuses a malformed id, template or snapshot name.
pub fn operation(action: &GuardAction) -> Result<Option<Operation>> {
    let op = match action {
        GuardAction::Vm { action } => match action {
            GuardVmAction::Create { id, template } => vm(
                id,
                Action::VmCreate(VmCreate {
                    template: canonical(template)?,
                }),
            )?,
            GuardVmAction::Start { id } => vm(id, Action::VmStart)?,
            GuardVmAction::Stop { id, force } => vm(id, Action::VmStop(VmStop { force: *force }))?,
            GuardVmAction::Snapshot { id } => vm(id, Action::VmSnapshot)?,
            GuardVmAction::Revert { id, snapshot } => vm(
                id,
                Action::VmRevert(VmRevert {
                    snapshot: canonical(snapshot)?,
                }),
            )?,
            GuardVmAction::Retire { id } => vm(id, Action::VmRetire)?,
        },
        GuardAction::Compose { action } => match action {
            GuardComposeAction::Create {
                id,
                template,
                ports,
            } => compose(
                id,
                Action::ComposeCreate(ComposeCreate {
                    template: canonical(template)?,
                    ports: parse_ports(ports)?,
                }),
            )?,
            GuardComposeAction::Update { id, template } => compose(
                id,
                Action::ComposeUpdate(ComposeUpdate {
                    template: canonical(template)?,
                }),
            )?,
            GuardComposeAction::Start { id } => compose(id, Action::ComposeStart)?,
            GuardComposeAction::Stop { id } => compose(id, Action::ComposeStop)?,
            GuardComposeAction::Restart { id } => compose(id, Action::ComposeRestart)?,
            GuardComposeAction::Status { id } => compose(id, Action::ComposeStatus)?,
            GuardComposeAction::Logs { id, service, lines } => compose(
                id,
                Action::ComposeLogs(ComposeLogs {
                    service: canonical(service)?,
                    lines: *lines,
                }),
            )?,
            GuardComposeAction::Remove { id } => compose(id, Action::ComposeRemove)?,
        },
        GuardAction::Inventory { kind } => Operation::host(Action::InventoryList(InventoryList {
            kind: match kind {
                GuardKind::Vm => ResourceKind::Vm,
                GuardKind::Compose => ResourceKind::ComposeProject,
            },
        }))?,
        GuardAction::Diagnostics => Operation::host(Action::DiagnosticsRun)?,
        GuardAction::Telemetry => Operation::host(Action::TelemetrySnapshot)?,
        GuardAction::Request { .. } => return Ok(None),
    };
    Ok(Some(op))
}

/// Read a whole request from `path`, or stdin for `-`, and check it against
/// the schema.
fn request_file(path: &Path) -> Result<Request> {
    let mut raw = Vec::new();
    if path == Path::new("-") {
        let _ = std::io::stdin()
            .lock()
            .take(MAX_REQUEST + 1)
            .read_to_end(&mut raw)
            .context("reading the request from stdin")?;
    } else {
        let _ = std::fs::File::open(path)
            .with_context(|| format!("opening {}", path.display()))?
            .take(MAX_REQUEST + 1)
            .read_to_end(&mut raw)
            .with_context(|| format!("reading {}", path.display()))?;
    }
    if raw.len() as u64 > MAX_REQUEST {
        bail!("the request is larger than {MAX_REQUEST} bytes");
    }
    let text = String::from_utf8(raw).context("the request is not UTF-8")?;
    Ok(Request::from_json(&text)?)
}

/// The request `args` stand for, with a fresh request id unless the request
/// was given whole.
///
/// # Errors
///
/// Refuses malformed input before anything is sent.
pub fn request(args: &GuardArgs) -> Result<Request> {
    if let GuardAction::Request { json } = &args.action {
        if args.grant.is_some() {
            bail!("--grant does not combine with `request`; put the grant in the request file");
        }
        return request_file(json);
    }
    let op = operation(&args.action)?.context("internal: no operation")?;
    Ok(op.into_request(args.grant.as_deref())?)
}

/// Run `ugos-cli guard` and return the exit status to end with.
///
/// # Errors
///
/// Returns an error for malformed input, a missing transport, or a transport
/// failure. A refusal is not an error: it is printed and returned as status.
pub async fn run(args: &GuardArgs, fmt: OutputFormat, w: &mut impl Write) -> Result<i32> {
    let request = request(args)?;
    let spec = args
        .guard_command
        .as_deref()
        .context("--guard-command or UGOS_GUARD_COMMAND required")?;
    let transport = GuardCommand::parse(spec, Duration::from_secs(args.guard_timeout))?;
    let response = transport.send(&request).await?;
    match fmt {
        OutputFormat::Json => crate::output::print_json(w, &response)?,
        OutputFormat::Table => write!(w, "{}", client::render(&response))?,
    }
    Ok(client::exit_code(&response))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::future::Future;

    use clap::Parser as _;
    use serde_json::{Value, json};

    use super::*;
    use crate::cli::{Cli, Resource};

    fn guard_args(words: &[&str]) -> GuardArgs {
        let mut full = vec!["ugos", "guard"];
        full.extend_from_slice(words);
        match Cli::try_parse_from(full).unwrap().command {
            Resource::Guard(args) => args,
            other => panic!("{other:?}"),
        }
    }

    fn cli_request(argv: &[&str]) -> Request {
        request(&guard_args(argv)).unwrap()
    }

    /// Requests are compared without their ids, which are fresh each time.
    fn same(mut a: Request, mut b: Request) {
        let id = CanonicalId::parse("fixed").unwrap();
        a.request_id = id.clone();
        b.request_id = id;
        assert_eq!(a, b);
    }

    /// The same operation, as CLI arguments and as an MCP tool call.
    #[allow(clippy::too_many_lines)]
    fn cases() -> Vec<(Vec<&'static str>, &'static str, Value)> {
        vec![
            (
                vec!["inventory", "vm"],
                "ugos_guard_inventory_list",
                json!({"kind": "vm"}),
            ),
            (
                vec!["inventory", "compose"],
                "ugos_guard_inventory_list",
                json!({"kind": "compose_project"}),
            ),
            (vec!["diagnostics"], "ugos_guard_diagnostics_run", json!({})),
            (
                vec!["telemetry"],
                "ugos_guard_telemetry_snapshot",
                json!({}),
            ),
            (
                vec!["vm", "create", "dev-1", "--template", "base-1"],
                "ugos_guard_vm_create",
                json!({"id": "dev-1", "template": "base-1"}),
            ),
            (
                vec!["vm", "start", "dev-1"],
                "ugos_guard_vm_start",
                json!({"id": "dev-1"}),
            ),
            (
                vec!["vm", "stop", "dev-1"],
                "ugos_guard_vm_stop",
                json!({"id": "dev-1"}),
            ),
            (
                vec!["vm", "stop", "dev-1", "--force"],
                "ugos_guard_vm_stop",
                json!({"id": "dev-1", "force": true}),
            ),
            (
                vec!["vm", "snapshot", "dev-1"],
                "ugos_guard_vm_snapshot",
                json!({"id": "dev-1"}),
            ),
            (
                vec!["vm", "revert", "dev-1", "--snapshot", "s1"],
                "ugos_guard_vm_revert",
                json!({"id": "dev-1", "snapshot": "s1"}),
            ),
            (
                vec!["vm", "retire", "dev-1"],
                "ugos_guard_vm_retire",
                json!({"id": "dev-1"}),
            ),
            (
                vec!["--grant", "g.abc", "vm", "retire", "dev-1"],
                "ugos_guard_vm_retire",
                json!({"id": "dev-1", "grant": "g.abc"}),
            ),
            (
                vec!["compose", "create", "web", "--template", "stack-1"],
                "ugos_guard_compose_create",
                json!({"id": "web", "template": "stack-1"}),
            ),
            (
                vec![
                    "compose",
                    "create",
                    "web",
                    "--template",
                    "stack-1",
                    "--publish",
                    "http=18080",
                ],
                "ugos_guard_compose_create",
                json!({"id": "web", "template": "stack-1", "ports": {"http": 18080}}),
            ),
            (
                vec!["compose", "update", "web", "--template", "stack-2"],
                "ugos_guard_compose_update",
                json!({"id": "web", "template": "stack-2"}),
            ),
            (
                vec!["compose", "start", "web"],
                "ugos_guard_compose_start",
                json!({"id": "web"}),
            ),
            (
                vec!["compose", "stop", "web"],
                "ugos_guard_compose_stop",
                json!({"id": "web"}),
            ),
            (
                vec!["compose", "restart", "web"],
                "ugos_guard_compose_restart",
                json!({"id": "web"}),
            ),
            (
                vec!["compose", "status", "web"],
                "ugos_guard_compose_status",
                json!({"id": "web"}),
            ),
            (
                vec!["compose", "logs", "web", "--service", "app"],
                "ugos_guard_compose_logs",
                json!({"id": "web", "service": "app"}),
            ),
            (
                vec![
                    "compose",
                    "logs",
                    "web",
                    "--service",
                    "app",
                    "--lines",
                    "50",
                ],
                "ugos_guard_compose_logs",
                json!({"id": "web", "service": "app", "lines": 50}),
            ),
            (
                vec!["compose", "remove", "web"],
                "ugos_guard_compose_remove",
                json!({"id": "web"}),
            ),
        ]
    }

    #[test]
    fn the_cli_and_the_mcp_server_build_identical_requests() {
        let cases = cases();
        for (argv, tool, args) in &cases {
            let from_cli = cli_request(argv);
            let from_mcp = ugos_mcp::guard::request_for_tool(tool, args.clone()).unwrap();
            same(from_cli, from_mcp);
        }
        // Every guarded MCP tool is covered by a case.
        let tools = ugos_mcp::guard::tool_names();
        for tool in &tools {
            assert!(
                cases.iter().any(|(_, t, _)| t == tool),
                "no parity case for {tool}"
            );
        }
    }

    #[test]
    fn both_front_ends_refuse_the_same_malformed_input() {
        for bad in ["../etc", "a/b", "a b", "x;rm", "a..b"] {
            let args = guard_args(&["vm", "start", bad]);
            let cli = request(&args).unwrap_err().to_string();
            let mcp = ugos_mcp::guard::request_for_tool("ugos_guard_vm_start", json!({"id": bad}))
                .unwrap_err();
            assert!(cli.contains("invalid_request"), "{cli}");
            assert!(mcp.contains("invalid_request"), "{mcp}");
        }
        // A hidden flag is not a parameter of the tool.
        let mcp = ugos_mcp::guard::request_for_tool(
            "ugos_guard_vm_start",
            json!({"id": "dev-1", "privileged": true}),
        )
        .unwrap_err();
        assert!(mcp.contains("unknown field"), "{mcp}");
        assert!(
            Cli::try_parse_from(["ugos", "guard", "vm", "start", "dev-1", "--privileged"]).is_err()
        );
    }

    #[test]
    fn an_id_that_looks_like_a_flag_never_becomes_one() {
        // clap reads `--force` as the flag, not as the id, so it never reaches
        // the request; after `--` it is an id, and refused as one.
        let args = guard_args(&["vm", "start", "--", "--force"]);
        assert!(request(&args).is_err());
    }

    #[test]
    fn a_request_file_is_checked_against_the_schema() {
        let dir = std::env::temp_dir().join(format!("ugos-cli-guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.json");
        std::fs::write(
            &good,
            r#"{"schema":1,"request_id":"r1","resource":{"kind":"vm","id":"dev-1"},"op":{"action":"vm.start"}}"#,
        )
        .unwrap();
        let r = cli_request(&["request", "--json", good.to_str().unwrap()]);
        assert_eq!(r.request_id.as_str(), "r1");

        let smuggled = dir.join("smuggled.json");
        std::fs::write(
            &smuggled,
            r#"{"schema":1,"request_id":"r1","resource":{"kind":"vm","id":"dev-1"},"op":{"action":"vm.start"},"principal":"admin"}"#,
        )
        .unwrap();
        let args = guard_args(&["request", "--json", smuggled.to_str().unwrap()]);
        assert!(request(&args).is_err());

        let args = guard_args(&["--grant", "g", "request", "--json", good.to_str().unwrap()]);
        assert!(request(&args).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[cfg(unix)]
    #[test]
    fn a_refusal_is_printed_verbatim_and_exits_3() {
        // A stand-in guard that refuses whatever it is sent, echoing the id.
        let script = r#"read -r line; id=$(printf '%s' "$line" | sed 's/.*"request_id":"\([^"]*\)".*/\1/'); printf '{"schema":1,"request_id":"%s","status":"refused","refusal":{"code":"foreign_resource","message":"the resource belongs to another principal"},"receipt":"h"}\n' "$id""#;
        let mut args = guard_args(&["vm", "start", "dev-1"]);
        let path = std::env::temp_dir().join(format!("ugos-cli-guard-{}.sh", std::process::id()));
        std::fs::write(&path, script).unwrap();
        args.guard_command = Some(format!("/bin/sh {}", path.display()));
        let mut out = Vec::new();
        let code = block_on(run(&args, OutputFormat::Table, &mut out)).unwrap();
        assert_eq!(code, 3);
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("refused (foreign_resource): "), "{text}");

        let mut out = Vec::new();
        let code = block_on(run(&args, OutputFormat::Json, &mut out)).unwrap();
        assert_eq!(code, 3);
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["refusal"]["code"], "foreign_resource");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_missing_transport_is_an_error_not_a_silent_success() {
        let mut args = guard_args(&["diagnostics"]);
        args.guard_command = None;
        let mut out = Vec::new();
        assert!(block_on(run(&args, OutputFormat::Table, &mut out)).is_err());
        args.guard_command = Some("/nonexistent/ugos-guard-transport".into());
        let err = block_on(run(&args, OutputFormat::Table, &mut out)).unwrap_err();
        assert!(err.to_string().contains("could not start"), "{err}");
        assert_eq!(out, Vec::<u8>::new());
    }

    #[test]
    fn the_unguarded_commands_are_unchanged() {
        let cli = Cli::try_parse_from(["ugos", "vm", "start", "dev-1"]).unwrap();
        assert!(matches!(cli.command, Resource::Vm { .. }));
        let cli = Cli::try_parse_from(["ugos", "vm", "list"]).unwrap();
        assert!(matches!(cli.command, Resource::Vm { .. }));
    }
}
