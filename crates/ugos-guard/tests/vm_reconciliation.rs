//! Unresolved VM custody must gate even an administrator presenting a grant.

#![allow(clippy::unwrap_used)]

mod common;

use common::{AcceptGrants, Fake, block, create_vm, executor_with, id, who};
use serde_json::json;
use ugos_guard::audit::{Phase, verify_chain};
use ugos_guard::executor::{Executor, GrantVerifier, Outcome};
use ugos_guard::grant::{GrantDecision, GrantUse};
use ugos_guard::ownership::VmAllocation;
use ugos_guard::{Refusal, RefusalCode, Request};

const MARKER: &str = "synthetic-private-token";

#[derive(Default)]
struct Probe {
    calls: usize,
    accept: bool,
}

impl GrantVerifier for Probe {
    fn verify(
        &mut self,
        grant: &str,
        request: &Request,
        principal: &str,
        generation: &str,
        now: u64,
    ) -> Result<GrantUse, Refusal> {
        self.calls += 1;
        assert_eq!(grant, MARKER);
        assert_eq!(principal, "owner");
        assert_eq!(generation, "initial");
        assert_eq!(request.resource.to_string(), "vm:sandbox");
        assert_eq!(request.op.name(), "vm.retire");
        if !self.accept {
            return Err(Refusal::new(RefusalCode::GrantRequired, "fixture denied"));
        }
        AcceptGrants.verify(grant, request, principal, generation, now)
    }
}

fn ask(ex: &mut Executor<Fake, Probe>, rid: &str, action: &str) -> Outcome {
    let body = json!({
        "schema": 1, "request_id": rid, "grant": MARKER,
        "resource": {"kind": "vm", "id": "sandbox"}, "op": {"action": action}
    });
    let response = block(ex.handle(&who("key-owner"), &body.to_string()));
    let receipts = ex.audit.receipts();
    let last = receipts.last().unwrap();
    assert_eq!(last.entry.request_id, rid);
    assert_eq!(response.receipt.as_ref(), Some(&last.hash));
    assert!(!serde_json::to_string(&response).unwrap().contains(MARKER));
    assert!(!serde_json::to_string(receipts).unwrap().contains(MARKER));
    verify_chain(receipts).unwrap();
    response.outcome
}

fn refused(ex: &mut Executor<Fake, Probe>, rid: &str, action: &str, expected: RefusalCode) {
    let before = ex.ownership.clone();
    let calls = ex.backend.calls();
    let n = ex.audit.receipts().len();
    let outcome = ask(ex, rid, action);
    assert!(matches!(outcome, Outcome::Refused { refusal } if refusal.code == expected));
    assert_eq!(ex.ownership, before);
    assert_eq!(ex.backend.calls(), calls);
    assert_eq!(ex.audit.receipts().len(), n + 1);
    let entry = &ex.audit.receipts()[n].entry;
    assert_eq!(entry.phase, Phase::Refused);
    assert_eq!(entry.refusal.as_ref().unwrap().code, expected);
    assert!(!entry.ok);
}

#[test]
fn unresolved_creation_blocks_retirement_before_verification() {
    let mut ex = executor_with(Probe::default());
    create_vm(&mut ex, "key-a", "initial", "sandbox");
    ex.ownership
        .managed
        .get_mut("vm:sandbox")
        .unwrap()
        .backend_id = None;
    refused(&mut ex, "pending", "vm.retire", RefusalCode::Conflict);
    assert_eq!(ex.grants.calls, 0);
    assert!(ex.audit.receipts().last().unwrap().entry.grant.is_none());
}

#[test]
fn retirement_reconciliation_requires_a_fresh_authorized_request() {
    let mut ex = executor_with(Probe::default());
    create_vm(&mut ex, "key-b", "other", "peer");
    assert!(ex.ownership.retiring_vms.insert("nas-peer".into()));
    let peer_only = ex.ownership.clone();
    create_vm(&mut ex, "key-a", "initial", "sandbox");
    assert!(ex.ownership.retiring_vms.insert("nas-sandbox".into()));
    let _ = ex.ownership.vm_allocations.insert(
        id("sandbox"),
        VmAllocation {
            vcpus: 2,
            memory_mib: 512,
            disk_gib: 8,
        },
    );

    refused(&mut ex, "start", "vm.start", RefusalCode::Conflict);
    assert_eq!(ex.grants.calls, 0);
    assert!(ex.audit.receipts().last().unwrap().entry.grant.is_none());

    refused(&mut ex, "retry", "vm.retire", RefusalCode::GrantRequired);
    assert_eq!(ex.grants.calls, 1);
    let denied = ex
        .audit
        .receipts()
        .last()
        .unwrap()
        .entry
        .grant
        .clone()
        .unwrap();
    assert_eq!(denied.decision, GrantDecision::Refused);
    assert!(denied.used.is_none());

    ex.grants.accept = true;
    refused(&mut ex, "retry", "vm.retire", RefusalCode::Replay);
    assert_eq!(ex.grants.calls, 1);
    assert!(ex.audit.receipts().last().unwrap().entry.grant.is_none());

    let n = ex.audit.receipts().len();
    assert!(matches!(
        ask(&mut ex, "fresh", "vm.retire"),
        Outcome::Ok { .. }
    ));
    assert_eq!(ex.grants.calls, 2);
    assert_eq!(ex.ownership, peer_only);
    assert_eq!(&ex.backend.calls()[2..], &["vm.retire vm:sandbox by owner"]);
    let tail = &ex.audit.receipts()[n..];
    assert_eq!(tail.len(), 2);
    for (receipt, phase) in tail.iter().zip([Phase::Intent, Phase::Outcome]) {
        assert_eq!(receipt.entry.phase, phase);
        assert!(receipt.entry.ok);
        let grant = receipt.entry.grant.as_ref().unwrap();
        assert_eq!(grant.decision, GrantDecision::Accepted);
        assert_eq!(grant.token_sha256, denied.token_sha256);
        assert_eq!(grant.used.as_ref().unwrap().key_id, "test-key");
    }
}
