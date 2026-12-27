//! Offline VM authorization through the executor, including persisted nonce use.

#![allow(clippy::unwrap_used)]

mod common;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{TempDir, code, count, create_vm, executor, executor_with, handle, id, req};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use ugos_guard::audit::{Phase, verify_chain};
use ugos_guard::grant::{
    Ed25519Grants, GRANT_VERSION, GrantConfig, NonceStore, Statement, TrustedKey, encode, key_id,
    request_digest, signing_input,
};
use ugos_guard::{RefusalCode, Request};

#[test]
fn retirement_is_scoped_to_the_owner_and_recorded_once() {
    let mut ex = executor();
    create_vm(&mut ex, "key-a", "initial", "sandbox");
    let original = ex.ownership.clone();
    let retire = |rid| req(rid, "vm", "sandbox", json!({"action": "vm.retire"}));
    for (identity, reason) in [
        ("unmapped", RefusalCode::UnknownPrincipal),
        ("key-obs", RefusalCode::RoleInsufficient),
        ("key-b", RefusalCode::ForeignResource),
        ("key-owner", RefusalCode::GrantRequired),
    ] {
        let result = handle(&mut ex, identity, &retire(identity));
        assert_eq!(code(&result), Some(reason));
        assert_eq!(ex.ownership, original);
        assert_eq!(ex.backend.calls().len(), 1);
    }

    let body = retire("final");
    assert_eq!(code(&handle(&mut ex, "key-a", &body)), None);
    assert!(ex.ownership.managed.is_empty());
    let replay = handle(&mut ex, "key-a", &body);
    assert_eq!(code(&replay), Some(RefusalCode::Replay));
    let calls = ex.backend.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1], "vm.retire vm:sandbox by worker-a");
    assert_eq!(count(&ex.audit, Phase::Refused), 5);
    assert_eq!(count(&ex.audit, Phase::Intent), 2);
    assert_eq!(count(&ex.audit, Phase::Outcome), 2);
    verify_chain(ex.audit.receipts()).unwrap();
}

#[test]
fn expired_grant_cannot_spend_a_nonce_and_reopening_preserves_replay_protection() {
    let dir = TempDir::new("authorization");
    let path = dir.path().join("nonces");
    let ledger = NonceStore::new(&path);
    ledger.initialize().unwrap();
    let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let public = signer.public_key().as_ref();
    let config = GrantConfig {
        trusted_keys: vec![TrustedKey {
            label: "fixture".into(),
            public_key: URL_SAFE_NO_PAD.encode(public),
        }],
        max_ttl_secs: 60,
        clock_skew_secs: 0,
        revocation_file: None,
    };
    let mut ex = executor_with(Ed25519Grants::new(&config, &path).unwrap());
    create_vm(&mut ex, "key-a", "initial", "sandbox");
    let original = ex.ownership.clone();
    let now = (ex.now)();
    let nonce = "ab".repeat(16);
    // Give every request a different ID so the audit replay check cannot
    // mask a failure to enforce one-time use in the grant ledger.
    for (rid, expires, expected) in [
        ("expired", now - 1, Some(RefusalCode::GrantRequired)),
        ("valid", now + 30, None),
        ("reused", now + 30, Some(RefusalCode::Replay)),
    ] {
        ex.grants = Ed25519Grants::new(&config, &path).unwrap();
        let body = req(rid, "vm", "sandbox", json!({"action": "vm.start"}));
        let mut request = Request::from_json(&body).unwrap();
        let statement = Statement {
            v: GRANT_VERSION,
            key_id: key_id(public),
            principal: id("owner"),
            action: request.op.name().into(),
            resource: request.resource.to_string(),
            created_by_request: id("initial"),
            request_sha256: request_digest(&request).unwrap(),
            not_before: expires - 60,
            expires,
            nonce: nonce.clone(),
        };
        let bytes = serde_json::to_vec(&statement).unwrap();
        let signature = signer.sign(&signing_input(&bytes));
        let token = encode(&bytes, signature.as_ref());
        request.grant = Some(token.clone());
        let wire = serde_json::to_string(&request).unwrap();
        let result = handle(&mut ex, "key-owner", &wire);
        assert_eq!(code(&result), expected, "{rid}: {result:?}");
        assert_eq!(ledger.is_spent(&nonce).unwrap(), rid != "expired");
        assert_eq!(ex.ownership, original);
        let receipts = ex.audit.receipts();
        let entry = &receipts.last().unwrap().entry;
        assert_eq!(entry.request_id, rid);
        assert_eq!(entry.principal, "owner");
        let used = entry.grant.as_ref().unwrap().used.is_some();
        assert_eq!(used, expected.is_none());
        assert!(!serde_json::to_string(receipts).unwrap().contains(&token));
        assert!(!serde_json::to_string(&result).unwrap().contains(&token));
        verify_chain(receipts).unwrap();
    }
    let calls = ex.backend.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1], "vm.start vm:sandbox by owner");
}
