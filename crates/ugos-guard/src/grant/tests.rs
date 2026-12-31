#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unused_async_trait_impl
)]

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::json;

use super::{
    Ed25519Grants, GrantConfig, GrantDecision, GrantUse, NonceStore, PRIVATE_KEY_PREFIX,
    Revocations, Statement, TrustedKey, canonical_request, encode, key_id, request_digest,
    signing_input,
};
use crate::action::{Action, VmStop};
use crate::audit::{AuditLog, Phase, verify_chain};
use crate::backend::{Backend, Context, Done};
use crate::executor::{Executor, GrantVerifier, Outcome};
use crate::id::{CanonicalId, ResourceKind, ResourceRef};
use crate::ownership::{Managed, Ownership};
use crate::policy::Policy;
use crate::principal::{IdentityMap, Principal, Role, TransportIdentity};
use crate::refusal::{Refusal, RefusalCode};
use crate::request::Request;

const NOW: u64 = 1_700_000_000;
const N1: &str = "00112233445566778899aabbccddeeff";
const N2: &str = "ffeeddccbbaa99887766554433221100";
const N3: &str = "0123456789abcdef0123456789abcdef";

/// Stands in for the owner's tool: these tests are the only signing code in
/// this crate.
struct Owner {
    pair: Ed25519KeyPair,
    pkcs8: Vec<u8>,
}

impl Owner {
    fn new() -> Self {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pkcs8 = doc.as_ref().to_vec();
        Self {
            pair: Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap(),
            pkcs8,
        }
    }

    fn public(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.pair.public_key().as_ref())
    }

    fn id(&self) -> String {
        key_id(self.pair.public_key().as_ref())
    }

    fn sign(&self, s: &Statement) -> String {
        let body = serde_json::to_vec(s).unwrap();
        let sig = self.pair.sign(&signing_input(&body));
        encode(&body, sig.as_ref())
    }

    /// A statement for `request` by `principal`, valid for 600 s from NOW.
    fn statement(&self, request: &Request, principal: &str, nonce: &str) -> Statement {
        Statement {
            v: 1,
            key_id: self.id(),
            principal: CanonicalId::parse(principal).unwrap(),
            action: request.op.name().to_owned(),
            resource: request.resource.to_string(),
            created_by_request: CanonicalId::parse("r-0").unwrap(),
            request_sha256: request_digest(request).unwrap(),
            not_before: NOW,
            expires: NOW + 600,
            nonce: nonce.to_owned(),
        }
    }
}

struct Scratch(PathBuf);

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let mut suffix = [0_u8; 12];
    getrandom::fill(&mut suffix).unwrap();
    let dir = Scratch(
        std::env::temp_dir().join(format!("ugos-guard-grant-{}-{name}", hex::encode(suffix))),
    );
    std::fs::create_dir(&dir.0).unwrap();
    for file in ["grant-nonces.json", "n.json"] {
        NonceStore::new(dir.join(file)).initialize().unwrap();
    }
    dir
}

fn config(owner: &Owner) -> GrantConfig {
    GrantConfig {
        trusted_keys: vec![TrustedKey {
            label: "owner-device".into(),
            public_key: owner.public(),
        }],
        max_ttl_secs: 900,
        clock_skew_secs: 30,
        revocation_file: None,
    }
}

fn parse(v: &serde_json::Value) -> Request {
    Request::from_json(&v.to_string()).unwrap()
}

fn retire(rid: &str) -> Request {
    parse(&json!({
        "schema": 1,
        "request_id": rid,
        "resource": {"kind": "vm", "id": "vm-a"},
        "op": {"action": "vm.retire"},
    }))
}

fn verifier(owner: &Owner, dir: &Path) -> Ed25519Grants {
    Ed25519Grants::new(&config(owner), dir.join("grant-nonces.json")).unwrap()
}

fn code_of(r: Result<GrantUse, Refusal>) -> RefusalCode {
    r.expect_err("expected a refusal").code
}

#[test]
fn valid_grant_passes_once_then_is_a_replay() {
    let dir = scratch("once");
    let owner = Owner::new();
    let mut g = verifier(&owner, &dir);
    let req = retire("r-1");
    let token = owner.sign(&owner.statement(&req, "owner", N1));
    let used = g.verify(&token, &req, "owner", "r-0", NOW + 5).unwrap();
    assert_eq!(used.nonce, N1);
    assert_eq!(used.key_id, owner.id());
    assert_eq!(
        code_of(g.verify(&token, &req, "owner", "r-0", NOW + 6)),
        RefusalCode::Replay
    );
}

#[test]
fn spent_nonce_survives_a_restart() {
    // A crash right after verify: the action never ran, but the nonce was
    // written first, so a new process still refuses it.
    let dir = scratch("crash");
    let owner = Owner::new();
    let req = retire("r-1");
    let token = owner.sign(&owner.statement(&req, "owner", N1));
    {
        let mut g = verifier(&owner, &dir);
        let _ = g.verify(&token, &req, "owner", "r-0", NOW).unwrap();
    }
    assert!(
        NonceStore::new(dir.join("grant-nonces.json"))
            .is_spent(N1)
            .unwrap()
    );
    let mut reopened = verifier(&owner, &dir);
    assert_eq!(
        code_of(reopened.verify(&token, &req, "owner", "r-0", NOW + 1)),
        RefusalCode::Replay
    );
}

#[test]
fn missing_ledger_never_reinitializes_and_orphan_spends_are_visible() {
    let dir = scratch("loss");
    let store = NonceStore::new(dir.join("grant-nonces.json"));
    assert!(store.initialize().is_err());
    let owner = Owner::new();
    let mut g = verifier(&owner, &dir);
    let req = retire("r-1");
    let token = owner.sign(&owner.statement(&req, "owner", N1));
    assert!(g.verify(&token, &req, "owner", "r-0", NOW).is_ok());
    assert_eq!(
        store.unrecorded(&AuditLog::in_memory(), false).unwrap()[N1],
        "r-1"
    );
    std::fs::remove_file(store.path()).unwrap();
    assert_eq!(
        code_of(verifier(&owner, &dir).verify(&token, &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );
    assert!(store.initialize().is_err());
    assert!(!store.path().exists());
}

#[test]
fn increasing_skew_does_not_revive_an_already_spent_grant() {
    let dir = scratch("skew");
    let owner = Owner::new();
    let req = retire("skew-1");
    let token = owner.sign(&owner.statement(&req, "owner", N1));
    let mut ex = admin_executor(&owner, &dir);
    let admin = TransportIdentity::parse("key-admin").unwrap();
    let resp = block(ex.handle(&admin, &with_grant(&req, Some(&token))));
    assert!(matches!(resp.outcome, Outcome::Ok { .. }));
    let store = NonceStore::new(dir.join("grant-nonces.json"));
    assert!(store.unrecorded(&ex.audit, true).unwrap().is_empty());
    store.spend(N2, "another", NOW + 2000, NOW + 650).unwrap();
    let mut c = config(&owner);
    c.clock_skew_secs = super::MAX_CLOCK_SKEW_SECS;
    let mut restarted = Ed25519Grants::new(&c, store.path()).unwrap();
    assert_eq!(
        code_of(restarted.verify(&token, &req, "owner", "r-0", NOW + 651)),
        RefusalCode::Replay
    );
}

#[test]
fn replacement_generation_cannot_inherit_approval() {
    let dir = scratch("replacement");
    let owner = Owner::new();
    let mut ex = admin_executor(&owner, &dir);
    let req = retire("r-1");
    let token = owner.sign(&owner.statement(&req, "owner", N1));
    ex.ownership
        .managed
        .get_mut("vm:vm-a")
        .unwrap()
        .created_by_request = CanonicalId::parse("replacement").unwrap();
    let admin = TransportIdentity::parse("key-admin").unwrap();
    let resp = block(ex.handle(&admin, &with_grant(&req, Some(&token))));
    assert!(refused_with(&resp.outcome, RefusalCode::GrantRequired));
    assert!(ex.backend.calls.lock().unwrap().is_empty());
    assert!(
        !NonceStore::new(dir.join("grant-nonces.json"))
            .is_spent(N1)
            .unwrap()
    );
}

#[test]
fn damaged_nonce_store_refuses_rather_than_forgets() {
    let dir = scratch("damaged");
    let owner = Owner::new();
    std::fs::write(dir.join("grant-nonces.json"), "{ not json").unwrap();
    let mut g = verifier(&owner, &dir);
    let req = retire("r-1");
    let token = owner.sign(&owner.statement(&req, "owner", N1));
    assert_eq!(
        code_of(g.verify(&token, &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );
}

#[test]
fn expired_and_not_yet_valid_grants_are_refused() {
    let dir = scratch("window");
    let owner = Owner::new();
    let mut g = verifier(&owner, &dir);
    let req = retire("r-1");
    let token = owner.sign(&owner.statement(&req, "owner", N1));
    assert_eq!(
        code_of(g.verify(&token, &req, "owner", "r-0", NOW + 600 + 31)),
        RefusalCode::GrantRequired
    );
    assert_eq!(
        code_of(g.verify(&token, &req, "owner", "r-0", NOW - 31)),
        RefusalCode::GrantRequired
    );
    // Inside the skew allowance it passes; the refusals above spent nothing.
    assert!(g.verify(&token, &req, "owner", "r-0", NOW - 29).is_ok());
}

#[test]
fn grant_longer_than_the_maximum_is_refused() {
    let dir = scratch("ttl");
    let owner = Owner::new();
    let mut g = verifier(&owner, &dir);
    let req = retire("r-1");
    let mut s = owner.statement(&req, "owner", N1);
    s.expires = s.not_before + 901;
    assert_eq!(
        code_of(g.verify(&owner.sign(&s), &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );
    s.expires = s.not_before;
    assert_eq!(
        code_of(g.verify(&owner.sign(&s), &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );
}

#[test]
fn configured_limits_are_capped() {
    let owner = Owner::new();
    let mut c = config(&owner);
    c.max_ttl_secs = 3601;
    assert!(Ed25519Grants::new(&c, "unused").is_err());
    c.max_ttl_secs = 0;
    assert!(Ed25519Grants::new(&c, "unused").is_err());
    c.max_ttl_secs = 900;
    c.clock_skew_secs = 301;
    assert!(Ed25519Grants::new(&c, "unused").is_err());
}

#[test]
fn private_key_or_bad_public_key_in_config_is_refused() {
    let owner = Owner::new();
    let mut c = config(&owner);
    c.trusted_keys[0].public_key = format!(
        "{PRIVATE_KEY_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(&owner.pkcs8)
    );
    let err = Ed25519Grants::new(&c, "unused").unwrap_err();
    assert!(err.0.contains("private key"));
    c.trusted_keys[0].public_key = URL_SAFE_NO_PAD.encode(&owner.pkcs8);
    assert!(Ed25519Grants::new(&c, "unused").is_err());
    let mut twice = config(&owner);
    twice.trusted_keys.push(twice.trusted_keys[0].clone());
    assert!(Ed25519Grants::new(&twice, "unused").is_err());
    // There is no setting a private key could go in.
    assert!(
        serde_json::from_value::<GrantConfig>(json!({
            "trusted_keys": [], "private_key": "x"
        }))
        .is_err()
    );
}

#[test]
fn revoked_nonce_and_revoked_key_are_refused() {
    let dir = scratch("revoked");
    let owner = Owner::new();
    let list = dir.join("revoked.json");
    let mut c = config(&owner);
    c.revocation_file = Some(list.clone());
    let mut g = Ed25519Grants::new(&c, dir.join("n.json")).unwrap();
    let req = retire("r-1");
    let t1 = owner.sign(&owner.statement(&req, "owner", N1));

    // Configured but missing: nothing passes.
    assert_eq!(
        code_of(g.verify(&t1, &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );

    let mut r = Revocations::default();
    let _ = r.revoked_nonces.insert(N1.into());
    r.save(&list).unwrap();
    assert_eq!(
        code_of(g.verify(&t1, &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );
    Revocations::default().save(&list).unwrap();
    let mut restarted = Ed25519Grants::new(&c, dir.join("n.json")).unwrap();
    assert_eq!(
        code_of(restarted.verify(&t1, &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );
    r.save(&list).unwrap();
    // Another nonce from the same key still passes.
    let t2 = owner.sign(&owner.statement(&req, "owner", N2));
    assert!(g.verify(&t2, &req, "owner", "r-0", NOW).is_ok());

    // Revoking the key stops everything it signed, at the next request.
    let req3 = retire("r-3");
    let t3 = owner.sign(&owner.statement(&req3, "owner", N3));
    let _ = r.revoked_key_ids.insert(owner.id());
    r.save(&list).unwrap();
    assert_eq!(
        code_of(g.verify(&t3, &req3, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );
}

#[test]
fn forged_and_wrong_key_grants_are_refused() {
    let dir = scratch("forged");
    let owner = Owner::new();
    let stranger = Owner::new();
    let mut g = verifier(&owner, &dir);
    let req = retire("r-1");

    // Signed by a key the guard does not trust.
    let foreign = stranger.sign(&stranger.statement(&req, "owner", N1));
    assert_eq!(
        code_of(g.verify(&foreign, &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );

    // Claims the trusted key id but is signed by another key.
    let mut s = owner.statement(&req, "owner", N1);
    s.key_id = owner.id();
    assert_eq!(
        code_of(g.verify(&stranger.sign(&s), &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );

    // A genuine signature carried over to an edited statement.
    let good = owner.sign(&owner.statement(&req, "owner", N1));
    let parts: Vec<&str> = good.split('.').collect();
    let mut body: Statement =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    body.expires += 60;
    let edited = format!(
        "ugrant1.{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&body).unwrap()),
        parts[2]
    );
    assert_eq!(
        code_of(g.verify(&edited, &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );

    // A signature over the bare statement, without the signing context.
    let raw = serde_json::to_vec(&owner.statement(&req, "owner", N1)).unwrap();
    let no_context = encode(&raw, owner.pair.sign(&raw).as_ref());
    assert_eq!(
        code_of(g.verify(&no_context, &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );

    // None of those spent the nonce: the real grant still works.
    assert!(g.verify(&good, &req, "owner", "r-0", NOW).is_ok());
}

#[test]
fn grant_for_another_principal_action_resource_or_request_is_refused() {
    let dir = scratch("scope");
    let owner = Owner::new();
    let mut g = verifier(&owner, &dir);
    let req = retire("r-1");
    let token = owner.sign(&owner.statement(&req, "owner", N1));

    assert_eq!(
        code_of(g.verify(&token, &req, "worker-a", "r-0", NOW)),
        RefusalCode::GrantRequired
    );

    let stop = parse(&json!({
        "schema": 1, "request_id": "r-1",
        "resource": {"kind": "vm", "id": "vm-a"},
        "op": {"action": "vm.stop", "params": {}},
    }));
    assert_eq!(
        code_of(g.verify(&token, &stop, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );

    let mut other_vm = req.clone();
    other_vm.resource = ResourceRef::new(ResourceKind::Vm, CanonicalId::parse("vm-b").unwrap());
    assert_eq!(
        code_of(g.verify(&token, &other_vm, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );

    // Same action and resource, another request id: the digest differs.
    assert_eq!(
        code_of(g.verify(&token, &retire("r-2"), "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );

    // A changed parameter is a tampered request too.
    let gentle = parse(&json!({
        "schema": 1, "request_id": "r-9",
        "resource": {"kind": "vm", "id": "vm-a"},
        "op": {"action": "vm.stop", "params": {"force": false}},
    }));
    let mut forced = gentle.clone();
    forced.op = Action::VmStop(VmStop { force: true });
    let t = owner.sign(&owner.statement(&gentle, "owner", N2));
    assert_eq!(
        code_of(g.verify(&t, &forced, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );
    assert!(g.verify(&t, &gentle, "owner", "r-0", NOW).is_ok());
}

#[test]
fn malformed_tokens_are_refused() {
    let dir = scratch("malformed");
    let owner = Owner::new();
    let mut g = verifier(&owner, &dir);
    let req = retire("r-1");
    let good = owner.sign(&owner.statement(&req, "owner", N1));
    let truncated = good[..good.len() - 4].to_owned();
    let extra_part = format!("{good}.extra");
    let long = "a".repeat(5000);
    for bad in [
        "",
        "garbage",
        "ugrant1.",
        "ugrant1.abc",
        "ugrant1.!!!.???",
        "ugrant2.e30.AAAA",
        truncated.as_str(),
        extra_part.as_str(),
        long.as_str(),
    ] {
        assert_eq!(
            code_of(g.verify(bad, &req, "owner", "r-0", NOW)),
            RefusalCode::GrantRequired,
            "{bad}"
        );
    }
    // A statement with an extra field is not a statement.
    let mut v = serde_json::to_value(owner.statement(&req, "owner", N1)).unwrap();
    v["scope"] = json!("everything");
    let body = serde_json::to_vec(&v).unwrap();
    let extra = encode(&body, owner.pair.sign(&signing_input(&body)).as_ref());
    assert_eq!(
        code_of(g.verify(&extra, &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );
    // A short nonce.
    let s = owner.statement(&req, "owner", "abc");
    assert_eq!(
        code_of(g.verify(&owner.sign(&s), &req, "owner", "r-0", NOW)),
        RefusalCode::GrantRequired
    );
}

#[test]
fn canonical_form_ignores_layout_and_grant_but_not_values() {
    let a = Request::from_json(
        r#"{"op":{"params":{"force":true},"action":"vm.stop"},"schema":1,
            "resource":{"id":"vm-a","kind":"vm"},"request_id":"r-1","grant":"x"}"#,
    )
    .unwrap();
    let b = Request::from_json(
        r#"{ "schema": 1, "request_id": "r-1", "resource": {"kind": "vm", "id": "vm-a"},
             "op": {"action": "vm.stop", "params": {"force": true}} }"#,
    )
    .unwrap();
    assert_eq!(
        canonical_request(&a).unwrap(),
        canonical_request(&b).unwrap()
    );
    assert_eq!(
        String::from_utf8(canonical_request(&b).unwrap()).unwrap(),
        r#"{"op":{"action":"vm.stop","params":{"force":true}},"request_id":"r-1","resource":{"id":"vm-a","kind":"vm"},"schema":1}"#
    );
    let mut c = b.clone();
    c.op = Action::VmStop(VmStop { force: false });
    assert_ne!(request_digest(&b).unwrap(), request_digest(&c).unwrap());
}

#[cfg(unix)]
#[test]
fn atomic_writes_leave_other_siblings_untouched() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = scratch("siblings");
    let path = dir.join("n.json");
    let sibling = dir.join("n.json.tmp");
    std::fs::write(&sibling, b"untouched").unwrap();
    NonceStore::new(&path)
        .spend(N1, "one", NOW + 100, NOW)
        .unwrap();
    assert_eq!(std::fs::read(sibling).unwrap(), b"untouched");
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o077,
        0
    );
}

#[test]
fn spent_nonces_are_pruned_after_expiry() {
    let dir = scratch("prune");
    let store = NonceStore::new(dir.join("n.json"));
    store.spend(N1, "one", NOW + 100, NOW).unwrap();
    assert!(store.is_spent(N1).unwrap());
    store.spend(N2, "two", NOW + 1000, NOW + 101).unwrap();
    assert!(!store.is_spent(N1).unwrap());
    assert!(store.is_spent(N2).unwrap());
}

// Executor level: an administrator acting on another principal's resource.

#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<String>>,
    full: bool,
}

impl Backend for Fake {
    async fn reserve(
        &self,
        _: &Request,
        _: &Ownership,
    ) -> Result<Option<crate::capacity::Reservation>, Refusal> {
        if self.full {
            return Err(Refusal::new(RefusalCode::QuotaExceeded, "no room"));
        }
        Ok(None)
    }

    async fn exists(&self, _: &ResourceRef) -> Result<bool, Refusal> {
        Ok(false)
    }

    async fn execute(&self, ctx: Context<'_>) -> Result<Done, Refusal> {
        self.calls.lock().unwrap().push(format!(
            "{} {}",
            ctx.request.op.name(),
            ctx.request.resource
        ));
        Ok(Done::result(json!({"done": ctx.request.op.name()})))
    }
}

fn block<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn admin_executor(owner: &Owner, dir: &Path) -> Executor<Fake, Ed25519Grants> {
    let mut identities = IdentityMap::default();
    for (key, name, role) in [
        ("key-a", "worker-a", Role::DevOperator),
        ("key-b", "worker-b", Role::DevOperator),
        ("key-admin", "owner", Role::Administrator),
    ] {
        let _ = identities.principals.insert(
            key.into(),
            Principal {
                id: CanonicalId::parse(name).unwrap(),
                roles: std::iter::once(role).collect(),
            },
        );
    }
    let mut ownership = Ownership::default();
    ownership
        .insert(Managed {
            resource: ResourceRef::new(ResourceKind::Vm, CanonicalId::parse("vm-a").unwrap()),
            owner: CanonicalId::parse("worker-a").unwrap(),
            backend_id: Some("nas-vm-a".into()),
            template: None,
            created_at: NOW - 100,
            created_by_request: CanonicalId::parse("r-0").unwrap(),
        })
        .unwrap();
    Executor {
        identities,
        policy: Policy::default(),
        ownership,
        ownership_file: None,
        audit: AuditLog::open(dir.join("audit.jsonl")).unwrap(),
        backend: Fake::default(),
        grants: verifier(owner, dir),
        now: || NOW + 10,
    }
}

fn with_grant(req: &Request, token: Option<&str>) -> String {
    let mut v = serde_json::to_value(req).unwrap();
    if let Some(t) = token {
        v["grant"] = json!(t);
    }
    v.to_string()
}

fn refused_with(outcome: &Outcome, code: RefusalCode) -> bool {
    matches!(outcome, Outcome::Refused { refusal } if refusal.code == code)
}

#[test]
fn a_refusal_after_the_spend_leaves_nothing_to_reconcile() {
    let dir = scratch("no-room");
    let owner = Owner::new();
    let mut ex = admin_executor(&owner, &dir);
    ex.backend.full = true;
    let admin = TransportIdentity("key-admin".into());
    let req = retire("r-1");
    let token = owner.sign(&owner.statement(&req, "owner", N1));
    let resp = block(ex.handle(&admin, &with_grant(&req, Some(&token))));
    assert!(refused_with(&resp.outcome, RefusalCode::QuotaExceeded));
    assert!(ex.backend.calls.lock().unwrap().is_empty());

    let store = NonceStore::new(dir.join("grant-nonces.json"));
    // Without its receipt the spend stays open.
    let open = store.unrecorded(&AuditLog::in_memory(), true).unwrap();
    assert_eq!(open[N1], "r-1");
    // The receipt closes it, and the grant stays used.
    assert!(store.unrecorded(&ex.audit, true).unwrap().is_empty());
    assert!(store.is_spent(N1).unwrap());
    // A refusal that names the grant but did not spend it closes nothing.
    store.spend(N2, "r-2", NOW + 1000, NOW).unwrap();
    let again = retire("r-2");
    let bad = owner.sign(&owner.statement(&req, "owner", N2));
    let resp = block(ex.handle(&admin, &with_grant(&again, Some(&bad))));
    assert!(refused_with(&resp.outcome, RefusalCode::GrantRequired));
    assert_eq!(store.unrecorded(&ex.audit, true).unwrap()[N2], "r-2");
}

#[test]
fn administrator_on_foreign_resource_passes_only_with_a_valid_grant() {
    let dir = scratch("executor");
    let owner = Owner::new();
    let mut ex = admin_executor(&owner, &dir);
    let admin = TransportIdentity("key-admin".into());

    // No grant.
    let r1 = retire("r-1");
    let resp = block(ex.handle(&admin, &with_grant(&r1, None)));
    assert!(refused_with(&resp.outcome, RefusalCode::GrantRequired));

    // A grant minted for a different request.
    let r2 = retire("r-2");
    let wrong = owner.sign(&owner.statement(&r1, "owner", N2));
    let resp = block(ex.handle(&admin, &with_grant(&r2, Some(&wrong))));
    assert!(refused_with(&resp.outcome, RefusalCode::GrantRequired));

    // The right grant.
    let r3 = retire("r-3");
    let token = owner.sign(&owner.statement(&r3, "owner", N1));
    let resp = block(ex.handle(&admin, &with_grant(&r3, Some(&token))));
    assert!(matches!(resp.outcome, Outcome::Ok { .. }), "{resp:?}");
    assert_eq!(
        *ex.backend.calls.lock().unwrap(),
        vec!["vm.retire vm:vm-a".to_owned()]
    );

    // Receipts carry the decision.
    let receipts = ex.audit.receipts();
    verify_chain(receipts).unwrap();
    let refused: Vec<_> = receipts
        .iter()
        .filter(|r| r.entry.phase == Phase::Refused)
        .collect();
    assert_eq!(refused.len(), 2);
    // With no grant at all the policy refused before any verifier ran.
    assert!(refused[0].entry.grant.is_none());
    let g = refused[1].entry.grant.as_ref().unwrap();
    assert_eq!(g.decision, GrantDecision::Refused);
    assert!(g.used.is_none());
    let r3_receipts: Vec<_> = receipts
        .iter()
        .filter(|r| r.entry.request_id == "r-3")
        .collect();
    assert_eq!(r3_receipts.len(), 2);
    for r in r3_receipts {
        let g = r.entry.grant.as_ref().unwrap();
        assert_eq!(g.decision, GrantDecision::Accepted);
        let used = g.used.as_ref().unwrap();
        assert_eq!(used.nonce, N1);
        assert_eq!(used.key_id, owner.id());
    }

    let ledger = NonceStore::new(dir.join("grant-nonces.json"));
    assert!(ledger.unrecorded(&ex.audit, true).unwrap().is_empty());
    assert!(ledger.is_spent(N1).unwrap());
    // Neither the token nor any key material is written anywhere.
    let log = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    let nonces = std::fs::read_to_string(dir.join("grant-nonces.json")).unwrap();
    let rendered = serde_json::to_string(&resp).unwrap();
    let private = URL_SAFE_NO_PAD.encode(&owner.pkcs8);
    let signature = token.rsplit('.').next().unwrap().to_owned();
    for text in [&log, &nonces, &rendered] {
        for secret in [&token, &wrong, &private, &signature, &owner.public()] {
            assert!(!text.contains(secret.as_str()));
        }
    }

    // The same grant again, under a fresh request id, is refused.
    let mut again = r3;
    again.request_id = CanonicalId::parse("r-4").unwrap();
    let resp = block(ex.handle(&admin, &with_grant(&again, Some(&token))));
    assert!(matches!(&resp.outcome, Outcome::Refused { .. }));
    assert_eq!(ex.backend.calls.lock().unwrap().len(), 1);

    // The receipt chain on disk reopens and verifies.
    let reopened = AuditLog::open(dir.join("audit.jsonl")).unwrap();
    assert_eq!(reopened.receipts().len(), ex.audit.receipts().len());
}

#[test]
fn disabling_grants_preserves_the_chain_and_replay_history() {
    let dir = scratch("rollback");
    let owner = Owner::new();
    let mut ex = admin_executor(&owner, &dir);
    let admin = TransportIdentity::parse("key-admin").unwrap();
    let req = retire("rollback-1");
    let token = owner.sign(&owner.statement(&req, "owner", N1));
    let body = with_grant(&req, Some(&token));
    assert!(matches!(
        block(ex.handle(&admin, &body)).outcome,
        Outcome::Ok { .. }
    ));
    let mut disabled = Executor {
        identities: ex.identities,
        policy: ex.policy,
        ownership: ex.ownership,
        ownership_file: None,
        audit: AuditLog::open(dir.join("audit.jsonl")).unwrap(),
        backend: Fake::default(),
        grants: crate::executor::NoGrants,
        now: || NOW + 20,
    };
    let resp = block(disabled.handle(&admin, &body));
    assert!(refused_with(&resp.outcome, RefusalCode::Replay));
    verify_chain(disabled.audit.receipts()).unwrap();
    assert!(disabled.backend.calls.lock().unwrap().is_empty());
}

#[test]
fn non_administrator_cannot_use_a_grant_on_a_foreign_resource() {
    let dir = scratch("nonadmin");
    let owner = Owner::new();
    let mut ex = admin_executor(&owner, &dir);
    let req = retire("r-1");
    let token = owner.sign(&owner.statement(&req, "worker-b", N1));
    let resp = block(ex.handle(
        &TransportIdentity("key-b".into()),
        &with_grant(&req, Some(&token)),
    ));
    assert!(refused_with(&resp.outcome, RefusalCode::ForeignResource));
    assert!(ex.backend.calls.lock().unwrap().is_empty());
}
