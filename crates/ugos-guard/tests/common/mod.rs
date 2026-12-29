//! Shared helpers for the negative integration tests: a fake backend, a fixed
//! set of principals and private temporary state directories.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unused_async_trait_impl,
    clippy::missing_panics_doc,
    clippy::needless_pass_by_value
)]

use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use ugos_guard::audit::{AuditLog, Phase};
use ugos_guard::backend::{Backend, Context, Done};
use ugos_guard::executor::{Executor, GrantVerifier, NoGrants, Outcome};
use ugos_guard::grant::GrantUse;
use ugos_guard::id::{CanonicalId, ResourceRef};
use ugos_guard::ownership::Ownership;
use ugos_guard::policy::Policy;
use ugos_guard::principal::{IdentityMap, TransportIdentity};
use ugos_guard::{Refusal, RefusalCode, Request};

/// A NAS that records what it was asked and does it.
#[derive(Default)]
pub struct Fake {
    pub existing: Mutex<BTreeSet<String>>,
    pub calls: Mutex<Vec<String>>,
    pub fail_exists: bool,
}

impl Fake {
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Backend for Fake {
    async fn reserve(
        &self,
        _: &Request,
        _: &Ownership,
    ) -> Result<Option<ugos_guard::capacity::Reservation>, Refusal> {
        Ok(None)
    }

    async fn exists(&self, resource: &ResourceRef) -> Result<bool, Refusal> {
        if self.fail_exists {
            return Err(Refusal::new(RefusalCode::BackendError, "nas unreachable"));
        }
        Ok(self
            .existing
            .lock()
            .unwrap()
            .contains(&resource.to_string()))
    }

    async fn execute(&self, ctx: Context<'_>) -> Result<Done, Refusal> {
        self.calls.lock().unwrap().push(format!(
            "{} {} by {}",
            ctx.request.op.name(),
            ctx.request.resource,
            ctx.principal.id
        ));
        Ok(Done {
            result: json!({"done": ctx.request.op.name()}),
            backend_id: Some(format!("nas-{}", ctx.request.resource.id)),
        })
    }
}

/// A grant verifier that accepts any grant, to reach the paths behind one.
#[derive(Debug, Default)]
pub struct AcceptGrants;

impl GrantVerifier for AcceptGrants {
    fn verify(
        &mut self,
        _: &str,
        _: &Request,
        _: &str,
        _: &str,
        now: u64,
    ) -> Result<GrantUse, Refusal> {
        Ok(GrantUse {
            key_id: "test-key".into(),
            nonce: "0".repeat(32),
            not_before: now,
            expires: now + 60,
        })
    }
}

pub const IDENTITIES: &str = r#"{
  "principals": {
    "key-a":     {"id": "worker-a", "roles": ["dev_operator"]},
    "key-b":     {"id": "worker-b", "roles": ["dev_operator"]},
    "key-mgr":   {"id": "manager",  "roles": ["resource_manager"]},
    "key-obs":   {"id": "watcher",  "roles": ["observer"]},
    "key-owner": {"id": "owner",    "roles": ["administrator"]}
  }
}"#;

pub fn identities() -> IdentityMap {
    IdentityMap::from_json(IDENTITIES).unwrap()
}

pub fn executor_with<G: GrantVerifier>(grants: G) -> Executor<Fake, G> {
    Executor {
        identities: identities(),
        policy: Policy::default(),
        ownership: Ownership::default(),
        ownership_file: None,
        audit: AuditLog::in_memory(),
        backend: Fake::default(),
        grants,
        now: || 1_700_000_000,
    }
}

pub fn executor() -> Executor<Fake, NoGrants> {
    executor_with(NoGrants)
}

pub fn id(s: &str) -> CanonicalId {
    CanonicalId::parse(s).unwrap()
}

pub fn who(k: &str) -> TransportIdentity {
    TransportIdentity(k.into())
}

pub fn req(rid: &str, kind: &str, res: &str, op: Value) -> String {
    json!({
        "schema": 1,
        "request_id": rid,
        "resource": {"kind": kind, "id": res},
        "op": op,
    })
    .to_string()
}

pub fn vm_create() -> Value {
    json!({"action": "vm.create", "params": {"template": "tpl-1"}})
}

pub fn block<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

pub const fn code(outcome: &Outcome) -> Option<RefusalCode> {
    match outcome {
        Outcome::Refused { refusal } | Outcome::Failed { refusal } => Some(refusal.code),
        Outcome::Ok { .. } => None,
    }
}

pub fn handle<G: GrantVerifier>(ex: &mut Executor<Fake, G>, key: &str, body: &str) -> Outcome {
    block(ex.handle(&who(key), body)).outcome
}

/// Create `vm` as the principal behind `key`, and insist it worked.
pub fn create_vm<G: GrantVerifier>(ex: &mut Executor<Fake, G>, key: &str, rid: &str, vm: &str) {
    let out = handle(ex, key, &req(rid, "vm", vm, vm_create()));
    assert_eq!(code(&out), None, "create of {vm} by {key}: {out:?}");
}

/// How many receipts of `phase` the log holds.
pub fn count(log: &AuditLog, phase: Phase) -> usize {
    log.receipts()
        .iter()
        .filter(|r| r.entry.phase == phase)
        .count()
}

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A fresh, private directory under the system temp dir, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("ugos-guard-test-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        set_mode(&path, 0o700);
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
pub fn set_mode(_: &Path, _: u32) {}
