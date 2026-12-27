//! `ugos-guard`: answer one request, then exit.
//!
//! The guard reads one request as JSON from stdin, decides it, acts on the
//! NAS if allowed, writes one response as JSON to stdout and exits. It opens
//! no port and listens on nothing. The intended way to reach it is an SSH
//! forced command, one line per caller key in the guard account's
//! `authorized_keys`:
//!
//! ```text
//! restrict,command="/usr/local/bin/ugos-guard --config /etc/ugos-guard/config.json --identity worker-1" ssh-ed25519 AAAA... worker-1
//! ```
//!
//! The caller's identity is the `--identity` the operator wrote on that line.
//! It is never read from the request, and never from `SSH_ORIGINAL_COMMAND`,
//! which holds whatever the client typed and is ignored entirely.
//!
//! `ugos-guard verify-audit --config <path>` checks the receipt chain and
//! lists requests that were interrupted between intent and outcome. It is for
//! the operator, run locally.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use serde_json::json;
use ugos_guard::audit::{AuditLog, read_log, verify_chain};
use ugos_guard::backend::Backend;
use ugos_guard::config::GRANT_NONCE_FILE;
use ugos_guard::config::GuardConfig;
use ugos_guard::executor::{Executor, GrantVerifier, NoGrants, Outcome, Response, system_now};
use ugos_guard::grant::{Ed25519Grants, NonceStore, Revocations};
use ugos_guard::nas::backend::ConnectOnUse;
use ugos_guard::principal::TransportIdentity;
use ugos_guard::state::{Loaded, StateDir, StateError, StateLock};
use ugos_guard::{Refusal, RefusalCode, SCHEMA_VERSION};

/// Largest request read from stdin. A real one is a few hundred bytes.
const MAX_REQUEST: u64 = 64 * 1024;

/// How long a request waits for another one to release the state.
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// Exit status of `verify-audit` for a chain that does not verify.
const EXIT_BROKEN: u8 = 1;
/// Exit status of `verify-audit` for a sound chain with unfinished intents.
const EXIT_UNFINISHED: u8 = 3;

/// Policy enforcement for scoped UGOS operations: one request on stdin, one
/// response on stdout.
#[derive(Debug, Parser)]
#[command(name = "ugos-guard", version, about)]
struct Cli {
    /// The operator-owned configuration file.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// The transport identity, fixed by the operator in the forced command.
    #[arg(long)]
    identity: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Provision a new, empty state directory once, as the operator.
    InitState,
    /// Provision a fresh replay ledger under the state lock, before first use.
    InitGrants,
    /// Record prior provisioning without changing an intact legacy ledger.
    MigrateGrants,
    /// Add a cumulative owner snapshot under the state lock.
    InstallRevocations { snapshot: PathBuf },
    /// Verify the receipt chain and list unfinished intents.
    VerifyAudit,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::InitState) => {
            let Some(config) = cli
                .config
                .as_deref()
                .and_then(|path| GuardConfig::load(path).ok())
            else {
                let _ = writeln!(std::io::stderr(), "a valid --config is required");
                return ExitCode::from(2);
            };
            match initialize_state(&config) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    let _ = writeln!(std::io::stderr(), "state initialization refused: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::InitGrants) => {
            update_grants(cli.config.as_deref(), |cfg| provision_grants(cfg, None))
        }
        Some(Command::MigrateGrants) => update_grants(cli.config.as_deref(), |cfg| {
            let (dir, _loaded) = load_state(cfg, LOCK_WAIT)?;
            NonceStore::new(dir.file(GRANT_NONCE_FILE)?).migrate()?;
            Ok(())
        }),
        Some(Command::InstallRevocations { snapshot }) => {
            update_grants(cli.config.as_deref(), |cfg| {
                provision_grants(cfg, Some(&snapshot))
            })
        }
        Some(Command::VerifyAudit) => verify_audit(cli.config.as_deref()),
        None => serve_stdio(cli.config.as_deref(), cli.identity.as_deref()),
    }
}

/// A response to a request that never reached the executor, so no receipt
/// was written for it.
fn early(code: RefusalCode, message: &str) -> Response {
    Response {
        schema: SCHEMA_VERSION,
        request_id: "-".into(),
        outcome: Outcome::Refused {
            refusal: Refusal::new(code, message),
        },
        receipt: None,
    }
}

fn write_json(value: &impl serde::Serialize) -> ExitCode {
    let Ok(mut line) = serde_json::to_string(value) else {
        return ExitCode::FAILURE;
    };
    line.push('\n');
    let mut out = std::io::stdout().lock();
    if out
        .write_all(line.as_bytes())
        .and_then(|()| out.flush())
        .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Read at most [`MAX_REQUEST`] bytes of UTF-8 from `input`.
fn read_request(input: &mut impl Read) -> Result<String, Response> {
    let mut raw = Vec::new();
    if input.take(MAX_REQUEST + 1).read_to_end(&mut raw).is_err() {
        return Err(early(
            RefusalCode::InvalidRequest,
            "the request could not be read",
        ));
    }
    if raw.len() as u64 > MAX_REQUEST {
        return Err(early(
            RefusalCode::InvalidRequest,
            "the request is too large",
        ));
    }
    String::from_utf8(raw)
        .map_err(|_| early(RefusalCode::InvalidRequest, "the request is not UTF-8"))
}

/// Answer the one request on stdin.
///
/// Whatever happens, the caller gets a response on stdout and the process
/// exits 0; a non-zero exit means the response itself could not be written.
/// The details of a configuration problem stay out of the response, which
/// the requester reads; `verify-audit` shows them to the operator.
fn serve_stdio(config: Option<&Path>, identity: Option<&str>) -> ExitCode {
    let not_configured = || {
        early(
            RefusalCode::BackendError,
            "the guard is not configured correctly",
        )
    };
    let Some(config) = config.and_then(|path| GuardConfig::load(path).ok()) else {
        return write_json(&not_configured());
    };
    let Some(identity) = identity else {
        return write_json(&early(
            RefusalCode::UnknownPrincipal,
            "the guard was started without a transport identity",
        ));
    };
    let read = read_request(&mut std::io::stdin().lock());
    let input = match read {
        Ok(text) => text,
        Err(response) => return write_json(&response),
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return write_json(&not_configured());
    };
    let backend = ConnectOnUse::new(
        config.nas.clone(),
        config.vm.clone(),
        config.compose.clone(),
    );
    let response = runtime.block_on(serve(&config, identity, &input, backend));
    write_json(&response)
}

/// Only the operator may provision a fresh directory. Never repair partial state.
fn initialize_state(config: &GuardConfig) -> Result<(), StateError> {
    if !cfg!(unix) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the guard requires Unix",
        )
        .into());
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let _ = builder.mode(0o700);
    }
    builder.create(&config.state_dir)?;
    StateDir::open(&config.state_dir)?.initialize()
}

/// An ordinary request or audit check must never provision missing state.
fn open_state(config: &GuardConfig) -> Result<StateDir, StateError> {
    let dir = StateDir::open(&config.state_dir)?;
    for name in [
        ugos_guard::state::OWNERSHIP_FILE,
        ugos_guard::state::AUDIT_FILE,
    ] {
        let _ = fs::symlink_metadata(dir.file(name)?)?;
    }
    Ok(dir)
}

/// Retry `attempt` while another request holds the lock, until `wait` is up.
fn with_lock_wait<T>(
    wait: Duration,
    mut attempt: impl FnMut() -> Result<T, StateError>,
) -> Result<T, StateError> {
    let deadline = Instant::now() + wait;
    loop {
        match attempt() {
            Err(StateError::Locked) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            other => return other,
        }
    }
}

/// Take the exclusive state lock and load the record and the chain under it.
/// The lock is advisory and released when [`Loaded::lock`] is dropped, also
/// when the process dies.
fn load_state(config: &GuardConfig, wait: Duration) -> Result<(StateDir, Loaded), StateError> {
    let dir = open_state(config)?;
    let loaded = with_lock_wait(wait, || dir.try_load())?;
    Ok((dir, loaded))
}

fn update_grants(
    path: Option<&Path>,
    update: impl FnOnce(&GuardConfig) -> Result<(), StateError>,
) -> ExitCode {
    let Some(config) = path.and_then(|p| GuardConfig::load(p).ok()) else {
        return ExitCode::from(2);
    };
    match update(&config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "grant state update refused: {e}");
            ExitCode::FAILURE
        }
    }
}

fn provision_grants(config: &GuardConfig, snapshot: Option<&Path>) -> Result<(), StateError> {
    let (dir, loaded) = load_state(config, LOCK_WAIT)?;
    let grants = config
        .grants
        .as_ref()
        .ok_or_else(|| std::io::Error::other("missing grants configuration"))?;
    let store = NonceStore::new(dir.file(GRANT_NONCE_FILE)?);
    if let Some(source) = snapshot {
        let target = grants
            .revocation_file
            .as_ref()
            .ok_or_else(|| std::io::Error::other("missing revocation_file"))?;
        let current = Revocations::load(target)?;
        let next = Revocations::load(source)?;
        if !next.revoked_key_ids.is_superset(&current.revoked_key_ids)
            || !next.revoked_nonces.is_superset(&current.revoked_nonces)
        {
            return Err(std::io::Error::other("snapshot would remove revocations").into());
        }
        store
            .observe(&next)
            .map_err(|_| std::io::Error::other("revocations cannot be removed"))?;
        next.save(target)?;
    } else {
        if loaded
            .audit
            .receipts()
            .iter()
            .any(|r| r.entry.grant.as_ref().is_some_and(|g| g.used.is_some()))
        {
            return Err(std::io::Error::other("restore the existing grant ledger").into());
        }
        let initial = grants
            .revocation_file
            .as_deref()
            .map(Revocations::load)
            .transpose()?
            .unwrap_or_default();
        store.initialize_with(initial)?;
    }
    Ok(())
}

/// The grant verifier the configuration asks for, keeping its nonces in the
/// checked state directory. Without a `grants` section every grant is refused.
fn grant_verifier(
    config: &GuardConfig,
    dir: &StateDir,
    audit: &AuditLog,
) -> Result<Box<dyn GrantVerifier + Send>, StateError> {
    let Some(grants) = &config.grants else {
        return Ok(Box::new(NoGrants));
    };
    let nonces = dir.file(GRANT_NONCE_FILE)?;
    let _ = NonceStore::new(&nonces).unrecorded(audit, true)?;
    Ed25519Grants::new(grants, nonces)
        .map(|v| Box::new(v) as Box<dyn GrantVerifier + Send>)
        .map_err(|e| StateError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e.0)))
}

/// Take the exclusive state lock only.
fn lock_state(config: &GuardConfig, wait: Duration) -> Result<StateLock, StateError> {
    let dir = open_state(config)?;
    with_lock_wait(wait, || dir.try_lock())
}

/// Decide and perform one request under the state lock.
async fn serve<B: Backend>(
    config: &GuardConfig,
    identity: &str,
    input: &str,
    backend: B,
) -> Response {
    serve_with(config, identity, input, backend, LOCK_WAIT).await
}

async fn serve_with<B: Backend>(
    config: &GuardConfig,
    identity: &str,
    input: &str,
    backend: B,
    wait: Duration,
) -> Response {
    let (dir, loaded) = match load_state(config, wait) {
        Ok(state) => state,
        Err(StateError::Locked) => {
            return early(
                RefusalCode::Conflict,
                "the guard is busy with another request; try again",
            );
        }
        // A damaged record, a broken chain, a link or loose permissions:
        // nothing is attempted, and the details stay with the operator.
        Err(_) => {
            return early(
                RefusalCode::BackendError,
                "the guard's state could not be read; nothing was attempted",
            );
        }
    };
    let Loaded {
        lock,
        mut ownership,
        ownership_file,
        audit,
    } = loaded;
    // The configuration is the operator's list; the record never adds to it.
    ownership.protected = config.protected.iter().cloned().collect();
    let Ok(grants) = grant_verifier(config, &dir, &audit) else {
        return early(
            RefusalCode::BackendError,
            "the guard's state could not be read; nothing was attempted",
        );
    };
    let Ok(identity) = TransportIdentity::parse(identity) else {
        return early(
            RefusalCode::UnknownPrincipal,
            "the transport identity is not mapped to any principal",
        );
    };
    let mut executor = Executor {
        identities: config.identities.clone(),
        policy: config.policy.clone(),
        ownership,
        ownership_file: Some(ownership_file),
        audit,
        backend,
        grants,
        now: system_now,
    };
    let response = executor.handle(&identity, input).await;
    drop(lock);
    response
}

fn spends_without_intent(
    config: &GuardConfig,
    log: &AuditLog,
    store: &NonceStore,
) -> Result<std::collections::BTreeMap<String, String>, StateError> {
    // Only a never-provisioned guard may have no grant files. A dangling
    // symlink or inaccessible path is evidence of damage, not absence.
    let absent = |path: &Path| {
        fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    };
    if config.grants.is_none()
        && absent(store.path())
        && absent(&store.marker_path())
        && absent(&store.provisioning_path())
        && !log
            .receipts()
            .iter()
            .any(|r| r.entry.grant.as_ref().is_some_and(|g| g.used.is_some()))
    {
        return Ok(std::collections::BTreeMap::new());
    }
    Ok(store.unrecorded(log, false)?)
}

fn unfinished_intents(log: &AuditLog) -> Vec<serde_json::Value> {
    log.unfinished()
        .into_iter()
        .map(|r| {
            json!({
                "seq": r.seq,
                "at": r.entry.at,
                "request_id": r.entry.request_id,
                "principal": r.entry.principal,
                "action": r.entry.action,
                "resource": r.entry.resource,
            })
        })
        .collect()
}

fn pending_reservations(
    ownership: &ugos_guard::ownership::Ownership,
    receipts: &[ugos_guard::audit::Receipt],
    kind: ugos_guard::ResourceKind,
) -> Vec<serde_json::Value> {
    ownership
        .managed
        .values()
        .filter(|m| m.resource.kind == kind && m.backend_id.is_none())
        .map(|m| {
            let has_intent = receipts.iter().any(|r| {
                r.entry.phase == ugos_guard::audit::Phase::Intent
                    && r.entry.request_id == m.created_by_request.as_str()
                    && r.entry.resource == m.resource.to_string()
            });
            json!({
                "resource": m.resource,
                "request_id": m.created_by_request,
                "has_intent": has_intent,
            })
        })
        .collect()
}

/// Check the receipt chain and report unfinished intents, as JSON.
fn verify_audit(config: Option<&Path>) -> ExitCode {
    let report = |value: serde_json::Value, code: u8| {
        if write_json(&value) == ExitCode::SUCCESS {
            ExitCode::from(code)
        } else {
            ExitCode::FAILURE
        }
    };
    let Some(path) = config else {
        return report(json!({"ok": false, "error": "--config is required"}), 2);
    };
    let config = match GuardConfig::load(path) {
        Ok(c) => c,
        Err(e) => return report(json!({"ok": false, "error": e.to_string()}), EXIT_BROKEN),
    };
    let _lock = match lock_state(&config, LOCK_WAIT) {
        Ok(lock) => lock,
        Err(e) => {
            return report(
                json!({"ok": false, "error": format!("state directory: {e}")}),
                EXIT_BROKEN,
            );
        }
    };
    let path = config.audit_path();
    let receipts = match read_log(&path) {
        Ok(r) => r,
        Err(e) => {
            return report(
                json!({"ok": false, "error": format!("{}: {e}", path.display())}),
                EXIT_BROKEN,
            );
        }
    };
    if let Err(e) = verify_chain(&receipts) {
        return report(
            json!({"ok": false, "receipts": receipts.len(), "broken_at": e.seq, "error": e.reason}),
            EXIT_BROKEN,
        );
    }
    let log = match AuditLog::open(&path) {
        Ok(log) => log,
        Err(e) => return report(json!({"ok": false, "error": e.to_string()}), EXIT_BROKEN),
    };

    let unfinished = unfinished_intents(&log);
    let Ok(ownership) = config.ownership_file().load() else {
        return report(
            json!({"ok": false, "error": "cannot read ownership"}),
            EXIT_BROKEN,
        );
    };
    let pending_vms = pending_reservations(&ownership, &receipts, ugos_guard::ResourceKind::Vm);
    let pending_projects = pending_reservations(
        &ownership,
        &receipts,
        ugos_guard::ResourceKind::ComposeProject,
    );
    let store = open_state(&config)
        .and_then(|dir| dir.file(GRANT_NONCE_FILE))
        .map(NonceStore::new)
        .ok();
    let unrecorded = store
        .as_ref()
        .and_then(|store| spends_without_intent(&config, &log, store).ok());
    let Some(unrecorded) = unrecorded else {
        return report(
            json!({
                "ok": false,
                "error": "grant ledger unavailable",
                "receipts": receipts.len(),
                "head": receipts.last().map(|r| &r.hash),
                "unfinished": unfinished,
                "pending_vms": pending_vms,
                "pending_projects": pending_projects,
                "spends_without_intent": store.and_then(|store| store.inspect_unrecorded(&log).ok()),
            }),
            EXIT_BROKEN,
        );
    };
    let code = if unrecorded.is_empty()
        && unfinished.is_empty()
        && pending_vms.is_empty()
        && pending_projects.is_empty()
    {
        0
    } else {
        EXIT_UNFINISHED
    };
    report(
        json!({
            "ok": true,
            "receipts": log.receipts().len(),
            "head": log.receipts().last().map(|r| r.hash.clone()),
            "unfinished": unfinished,
            "spends_without_intent": unrecorded,
            "pending_vms": pending_vms,
            "pending_projects": pending_projects,
        }),
        code,
    )
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unused_async_trait_impl,
        clippy::needless_pass_by_value
    )]

    use std::future::Future;
    use std::sync::Mutex;

    use serde_json::{Value, json};
    use ugos_guard::backend::{Context, Done};
    use ugos_guard::id::ResourceRef;

    use super::*;

    /// Stands in for the NAS: records calls, knows no resources.
    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<String>>,
    }

    impl Backend for &Fake {
        async fn exists(&self, _: &ResourceRef) -> Result<bool, Refusal> {
            Ok(false)
        }

        async fn execute(&self, ctx: Context<'_>) -> Result<Done, Refusal> {
            self.calls.lock().unwrap().push(format!(
                "{} {}",
                ctx.request.op.name(),
                ctx.request.resource
            ));
            Ok(Done {
                result: json!({"done": ctx.request.op.name()}),
                backend_id: Some(format!("nas-{}", ctx.request.resource.id)),
            })
        }
    }

    fn config_json(state: &Path) -> Value {
        json!({
            "nas": {
                "host": "nas.invalid",
                "fingerprint": "00".repeat(32),
                "account": {"username": "guard", "uid": 1007, "role": "users"},
                "credentials_file": "/nonexistent/credentials.json"
            },
            "state_dir": state,
            "identities": {"principals": {
                "key-worker-1": {"id": "worker-1", "roles": ["dev_operator"]},
                "key-watcher": {"id": "watcher", "roles": ["observer"]}
            }},
            "policy": serde_json::to_value(ugos_guard::policy::Policy::default()).unwrap(),
            "protected": [{"kind": "vm", "id": "keep-me"}],
            "vm": {"enabled": true}
        })
    }

    fn temp_state(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ugos-guard-main-{name}-{}-{}",
            std::process::id(),
            system_now()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn config(state: &Path) -> GuardConfig {
        let text = config_json(state).to_string();
        let config = GuardConfig::from_json(&text, Path::new("test.json")).unwrap();
        initialize_state(&config).unwrap();
        config
    }

    #[test]
    fn grant_provisioning_is_explicit_and_snapshots_cannot_go_backwards() {
        let state = temp_state("grant-init");
        let mut cfg = config(&state);
        let dir = open_state(&cfg).unwrap();
        let list = dir.root().join("revoked.json");
        let snapshot = dir.root().join("next.json");
        let mut current = Revocations::default();
        current.save(&list).unwrap();
        cfg.grants = Some(ugos_guard::grant::GrantConfig {
            trusted_keys: vec![],
            max_ttl_secs: 600,
            clock_skew_secs: 30,
            revocation_file: Some(list.clone()),
        });
        provision_grants(&cfg, None).unwrap();
        assert!(provision_grants(&cfg, None).is_err());
        let _ = current.revoked_nonces.insert("a".repeat(32));
        current.save(&snapshot).unwrap();
        provision_grants(&cfg, Some(&snapshot)).unwrap();
        Revocations::default().save(&snapshot).unwrap();
        assert!(provision_grants(&cfg, Some(&snapshot)).is_err());
        assert_eq!(Revocations::load(&list).unwrap(), current);
        fs::remove_file(dir.file(GRANT_NONCE_FILE).unwrap()).unwrap();
        assert!(provision_grants(&cfg, None).is_err());
        fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn disabled_grants_still_require_both_files_after_first_use() {
        let state = temp_state("audit-rollback");
        let cfg = config(&state);
        let path = state.join("disabled.json");
        fs::write(&path, config_json(&state).to_string()).unwrap();
        let verify = || verify_audit(Some(&path));
        let store = NonceStore::new(state.join(GRANT_NONCE_FILE));
        let marker = store.marker_path();
        let audit = fs::read(cfg.audit_path()).unwrap();

        assert_eq!(verify(), ExitCode::SUCCESS);
        assert!(!marker.exists() && !store.path().exists());
        store.initialize().unwrap();
        assert_eq!(verify(), ExitCode::SUCCESS);

        store.spend("nonce", "r-1", 600, 1).unwrap();
        assert_eq!(verify(), ExitCode::from(EXIT_UNFINISHED));
        let evidence = fs::read(&marker).unwrap();
        fs::remove_file(store.path()).unwrap();
        assert_eq!(verify(), ExitCode::from(EXIT_BROKEN));
        assert!(!store.path().exists());
        assert_eq!(fs::read(marker).unwrap(), evidence);
        assert_eq!(fs::read(cfg.audit_path()).unwrap(), audit);
        fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn interrupted_spend_survives_loss_of_both_nonce_files() {
        let state = temp_state("audit-both");
        let mut cfg = config(&state);
        let path = state.join("disabled.json");
        fs::write(&path, config_json(&state).to_string()).unwrap();
        cfg.grants = Some(ugos_guard::grant::GrantConfig {
            trusted_keys: vec![],
            max_ttl_secs: 600,
            clock_skew_secs: 30,
            revocation_file: None,
        });
        provision_grants(&cfg, None).unwrap();
        let store = NonceStore::new(state.join(GRANT_NONCE_FILE));
        store.spend("nonce", "r-1", 600, 1).unwrap();
        fs::remove_file(store.path()).unwrap();
        fs::remove_file(store.marker_path()).unwrap();
        let result = verify_audit(Some(&path));
        let reset = provision_grants(&cfg, None);
        assert_eq!(result, ExitCode::from(EXIT_BROKEN));
        assert!(reset.is_err());
        assert!(!store.path().exists() && !store.marker_path().exists());
        fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn disabled_grants_reject_an_intact_ledger_without_its_marker() {
        let state = temp_state("audit-marker");
        let cfg = config(&state);
        let log = AuditLog::open(cfg.audit_path()).unwrap();
        let store = NonceStore::new(state.join(GRANT_NONCE_FILE));
        store.initialize().unwrap();
        let ledger = fs::read(store.path()).unwrap();
        fs::remove_file(store.marker_path()).unwrap();
        assert!(spends_without_intent(&cfg, &log, &store).is_err());
        assert!(!store.marker_path().exists());
        assert_eq!(fs::read(store.path()).unwrap(), ledger);
        fs::remove_dir_all(state).unwrap();
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn request(id: &str, resource: Value, op: Value) -> String {
        json!({"schema": 1, "request_id": id, "resource": resource, "op": op}).to_string()
    }

    const fn code(response: &Response) -> Option<RefusalCode> {
        match &response.outcome {
            Outcome::Refused { refusal } | Outcome::Failed { refusal } => Some(refusal.code),
            Outcome::Ok { .. } => None,
        }
    }

    #[test]
    fn the_identity_comes_from_the_command_line_not_the_request() {
        let state = temp_state("identity");
        let config = config(&state);
        let fake = Fake::default();
        // A principal named in the body is an unknown field, refused.
        let body = json!({
            "schema": 1, "request_id": "r1",
            "resource": {"kind": "vm", "id": "a"},
            "op": {"action": "vm.start"},
            "principal": "watcher"
        })
        .to_string();
        let r = block_on(serve(&config, "key-worker-1", &body, &fake));
        assert_eq!(code(&r), Some(RefusalCode::InvalidRequest));
        // An identity the map does not name gets nothing.
        let body = request(
            "r2",
            json!({"kind": "host", "id": "host"}),
            json!({"action": "diagnostics.run"}),
        );
        let r = block_on(serve(&config, "key-somebody", &body, &fake));
        assert_eq!(code(&r), Some(RefusalCode::UnknownPrincipal));
        assert!(fake.calls.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn create_then_inventory_then_foreign_and_protected_refusals() {
        let state = temp_state("flow");
        let config = config(&state);
        let fake = Fake::default();
        let created = block_on(serve(
            &config,
            "key-worker-1",
            &request(
                "r1",
                json!({"kind": "vm", "id": "dev-1"}),
                json!({"action": "vm.create", "params": {"template": "tmpl"}}),
            ),
            &fake,
        ));
        assert!(matches!(created.outcome, Outcome::Ok { .. }), "{created:?}");
        assert!(created.receipt.is_some());

        // The record survives the process: a fresh serve reads it back.
        let record = config.ownership_file().load().unwrap();
        assert_eq!(record.managed.len(), 1);

        let watcher = block_on(serve(
            &config,
            "key-watcher",
            &request(
                "r2",
                json!({"kind": "vm", "id": "dev-1"}),
                json!({"action": "vm.stop", "params": {}}),
            ),
            &fake,
        ));
        assert_eq!(code(&watcher), Some(RefusalCode::RoleInsufficient));

        let protected = block_on(serve(
            &config,
            "key-worker-1",
            &request(
                "r3",
                json!({"kind": "vm", "id": "keep-me"}),
                json!({"action": "vm.start"}),
            ),
            &fake,
        ));
        assert_eq!(code(&protected), Some(RefusalCode::ProtectedResource));

        let replay = block_on(serve(
            &config,
            "key-worker-1",
            &request(
                "r1",
                json!({"kind": "vm", "id": "dev-1"}),
                json!({"action": "vm.start"}),
            ),
            &fake,
        ));
        assert_eq!(code(&replay), Some(RefusalCode::Replay));

        assert_eq!(
            fake.calls.lock().unwrap().as_slice(),
            ["vm.create vm:dev-1"]
        );
        let receipts = read_log(&config.audit_path()).unwrap();
        verify_chain(&receipts).unwrap();
        // create: intent + outcome; then three refusals.
        assert_eq!(receipts.len(), 5);
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn loss_of_either_initialized_file_stops_before_provider_calls() {
        for name in [
            ugos_guard::state::OWNERSHIP_FILE,
            ugos_guard::state::AUDIT_FILE,
        ] {
            let state = temp_state(name);
            let config = config(&state);
            let fake = Fake::default();
            let body = |id| {
                request(
                    id,
                    json!({"kind":"host","id":"host"}),
                    json!({"action":"diagnostics.run"}),
                )
            };
            let done = block_on(serve(&config, "key-worker-1", &body("r1"), &fake));
            assert!(matches!(done.outcome, Outcome::Ok { .. }));
            let lost = state.join(name);
            fs::remove_file(&lost).unwrap();
            let fake = Fake::default();
            let refused = block_on(serve(&config, "key-worker-1", &body("r2"), &fake));
            assert_eq!(code(&refused), Some(RefusalCode::BackendError));
            assert!(fake.calls.lock().unwrap().is_empty());
            assert!(initialize_state(&config).is_err());
            assert!(!lost.exists());
            let _ = fs::remove_dir_all(&state);
        }
    }

    #[test]
    fn a_held_lock_refuses_with_conflict_and_touches_nothing() {
        let state = temp_state("lock");
        let config = config(&state);
        let held = lock_state(&config, Duration::ZERO).unwrap();
        let fake = Fake::default();
        let r = block_on(serve_with(
            &config,
            "key-worker-1",
            &request(
                "r1",
                json!({"kind": "host", "id": "host"}),
                json!({"action": "diagnostics.run"}),
            ),
            &fake,
            Duration::from_millis(50),
        ));
        assert_eq!(code(&r), Some(RefusalCode::Conflict));
        assert!(r.receipt.is_none());
        assert!(fake.calls.lock().unwrap().is_empty());
        drop(held);
        // Released: the next request goes through.
        let r = block_on(serve(
            &config,
            "key-worker-1",
            &request(
                "r2",
                json!({"kind": "host", "id": "host"}),
                json!({"action": "diagnostics.run"}),
            ),
            &fake,
        ));
        assert!(matches!(r.outcome, Outcome::Ok { .. }), "{r:?}");
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn a_broken_chain_is_never_extended() {
        let state = temp_state("broken");
        let config = config(&state);
        fs::create_dir_all(&state).unwrap();
        fs::write(config.audit_path(), "{\"not\": \"a receipt\"}\n").unwrap();
        let fake = Fake::default();
        let r = block_on(serve(
            &config,
            "key-worker-1",
            &request(
                "r1",
                json!({"kind": "host", "id": "host"}),
                json!({"action": "diagnostics.run"}),
            ),
            &fake,
        ));
        assert_eq!(code(&r), Some(RefusalCode::BackendError));
        assert!(fake.calls.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn oversized_and_non_utf8_requests_are_refused() {
        let mut big: &[u8] = &vec![b' '; usize::try_from(MAX_REQUEST).unwrap() + 1];
        let r = read_request(&mut big).unwrap_err();
        assert_eq!(code(&r), Some(RefusalCode::InvalidRequest));
        let mut bad: &[u8] = &[0xff, 0xfe];
        let r = read_request(&mut bad).unwrap_err();
        assert_eq!(code(&r), Some(RefusalCode::InvalidRequest));
        let mut ok: &[u8] = b"{}";
        assert_eq!(read_request(&mut ok).unwrap(), "{}");
    }

    #[test]
    fn the_command_line_takes_no_identity_from_the_environment() {
        let cli = Cli::try_parse_from(["ugos-guard", "--config", "/c.json"]).unwrap();
        assert!(cli.identity.is_none());
        let cli =
            Cli::try_parse_from(["ugos-guard", "--config", "/c.json", "--identity", "k"]).unwrap();
        assert_eq!(cli.identity.as_deref(), Some("k"));
        let cli =
            Cli::try_parse_from(["ugos-guard", "verify-audit", "--config", "/c.json"]).unwrap();
        assert!(matches!(cli.command, Some(Command::VerifyAudit)));
    }
}
