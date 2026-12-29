//! Validate, authorize, act and record, in that order.
//!
//! An [`Executor`] handles one request at a time through `&mut self`. A guard
//! process that serves several callers must hold an exclusive lock on its
//! state directory for the whole of [`Executor::handle`], so two requests
//! never decide against the same ownership record at once.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::action::ActionClass;
use crate::audit::{AuditLog, Entry, LogRead, Phase};
use crate::backend::{Backend, Context, Done};
use crate::grant::{GrantRecord, GrantUse};
use crate::id::CanonicalId;
use crate::ownership::{Managed, Ownership, OwnershipFile, PendingUpdate};
use crate::policy::{Allowance, Policy};
use crate::principal::{IdentityMap, Principal, TransportIdentity};
use crate::refusal::{Refusal, RefusalCode};
use crate::request::{Request, SCHEMA_VERSION};

/// How a request ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    /// Done; `result` is what the backend returned.
    Ok {
        /// The backend's result.
        result: Value,
    },
    /// Refused before anything was attempted.
    Refused {
        /// Why.
        refusal: Refusal,
    },
    /// Allowed, attempted, and failed at the NAS or while recording.
    Failed {
        /// Why.
        refusal: Refusal,
    },
}

/// The answer to one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    /// The schema version of this response.
    pub schema: u32,
    /// The request id, or `-` when it could not be read.
    pub request_id: String,
    /// How it ended.
    #[serde(flatten)]
    pub outcome: Outcome,
    /// Hash of the last receipt written for this request, if any was.
    pub receipt: Option<String>,
}

/// Verifies a short-lived owner grant presented with a request.
///
/// The default refuses every grant, so nothing that needs one passes until a
/// real verifier, such as [`crate::grant::Ed25519Grants`], is configured.
pub trait GrantVerifier {
    /// Check `grant` for exactly `request` by `principal` at `now`, seconds
    /// since the Unix epoch, and spend it.
    ///
    /// A verifier that returns `Ok` must already have recorded the grant as
    /// used, durably, so a crash after this call cannot allow it twice.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::GrantRequired`] (or [`RefusalCode::Replay`])
    /// when the grant does not verify.
    fn verify(
        &mut self,
        grant: &str,
        request: &Request,
        principal: &str,
        generation: &str,
        now: u64,
    ) -> Result<GrantUse, Refusal>;
}

impl<G: GrantVerifier + ?Sized> GrantVerifier for Box<G> {
    fn verify(
        &mut self,
        grant: &str,
        request: &Request,
        principal: &str,
        generation: &str,
        now: u64,
    ) -> Result<GrantUse, Refusal> {
        (**self).verify(grant, request, principal, generation, now)
    }
}

/// The verifier that accepts nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoGrants;

impl GrantVerifier for NoGrants {
    fn verify(
        &mut self,
        _: &str,
        _: &Request,
        _: &str,
        _: &str,
        _: u64,
    ) -> Result<GrantUse, Refusal> {
        Err(Refusal::new(
            RefusalCode::GrantRequired,
            "no grant verifier is configured",
        ))
    }
}

/// The guard's state and its backend.
pub struct Executor<B, G = NoGrants> {
    /// Transport identity to principal.
    pub identities: IdentityMap,
    /// The role matrix.
    pub policy: Policy,
    /// Managed and protected resources.
    pub ownership: Ownership,
    /// Where `ownership` is kept, if anywhere.
    pub ownership_file: Option<OwnershipFile>,
    /// The receipt chain.
    pub audit: AuditLog,
    /// The NAS side.
    pub backend: B,
    /// Grant verification.
    pub grants: G,
    /// The clock, as seconds since the Unix epoch.
    pub now: fn() -> u64,
}

/// Seconds since the Unix epoch from the system clock.
#[must_use]
pub fn system_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Whether the mark `op` leaves in the ownership record is taken back when its
/// intent cannot be written. A VM create and a retirement keep theirs, for
/// [`Ownership::pending_vm_creates`] and a repeated retirement to resolve.
const fn restores_mark(op: &crate::action::Action) -> bool {
    use crate::action::Action::{ComposeCreate, ComposeStart, ComposeUpdate, VmRevert, VmSnapshot};
    matches!(
        op,
        ComposeCreate(_) | ComposeUpdate(_) | ComposeStart | VmSnapshot | VmRevert(_)
    )
}

/// Whether `op` can leave a snapshot behind that nobody was told about.
const fn marks_vm(op: &crate::action::Action) -> bool {
    use crate::action::Action::{VmRevert, VmSnapshot};
    matches!(op, VmSnapshot | VmRevert(_))
}

impl<B: Backend, G: GrantVerifier> Executor<B, G> {
    fn record(&mut self, mut entry: Entry) -> Result<String, Refusal> {
        entry.at = (self.now)();
        self.audit.append(entry).map(|r| r.hash).map_err(|e| {
            Refusal::new(
                RefusalCode::BackendError,
                format!("the audit log could not be written: {e}"),
            )
        })
    }

    fn refuse(&mut self, base: Entry, refusal: Refusal) -> Response {
        let request_id = base.request_id.clone();
        let entry = Entry {
            phase: Phase::Refused,
            ok: false,
            refusal: Some(refusal.clone()),
            ..base
        };
        // A refusal that cannot be recorded is still a refusal.
        let receipt = self.record(entry).ok();
        Response {
            schema: SCHEMA_VERSION,
            request_id,
            outcome: Outcome::Refused { refusal },
            receipt,
        }
    }

    /// Refuse to act on anything an earlier request left unresolved.
    fn settled(&self, request: &Request) -> Result<(), Refusal> {
        let conflict = |why: &str| Err(Refusal::new(RefusalCode::Conflict, why));
        let resource = &request.resource;
        if resource.kind == crate::id::ResourceKind::Vm
            && let Some(record) = self.ownership.get(resource)
        {
            let Some(id) = &record.backend_id else {
                return conflict("VM creation is unresolved; reconcile ownership before acting");
            };
            if self.ownership.retiring_vms.contains(id)
                && !matches!(request.op, crate::action::Action::VmRetire)
            {
                return conflict(
                    "VM retirement is unresolved; only retirement reconciliation is permitted",
                );
            }
            if self.ownership.unsettled_vms.contains_key(&resource.id) {
                return conflict(
                    "a snapshot or revert of the VM is unresolved; reconcile it before acting",
                );
            }
        }
        if self.ownership.pending_update(resource).is_some() {
            return conflict("a project update or start is unresolved; reconcile it before acting");
        }
        Ok(())
    }

    /// Resolve, parse and authorize, or say why not.
    async fn admit(
        &mut self,
        identity: &TransportIdentity,
        json: &str,
    ) -> Result<(Principal, Request, Entry), Response> {
        let mut base = Entry {
            at: 0,
            request_id: "-".into(),
            principal: "-".into(),
            action: "-".into(),
            resource: "-".into(),
            phase: Phase::Refused,
            ok: false,
            cleanup_volumes: Vec::new(),
            log_read: None,
            refusal: None,
            grant: None,
        };
        let principal = match self.identities.resolve(identity) {
            Ok(p) => p,
            Err(r) => return Err(self.refuse(base, r)),
        };
        base.principal = principal.id.to_string();
        let request = match Request::from_json(json) {
            Ok(r) => r,
            Err(r) => return Err(self.refuse(base, r)),
        };
        base.request_id = request.request_id.to_string();
        base.action = request.op.name().to_owned();
        base.resource = request.resource.to_string();
        base.log_read = LogRead::asked(&request.op);

        if self.audit.seen(request.request_id.as_str()) {
            let r = Refusal::new(RefusalCode::Replay, "the request id was already used");
            return Err(self.refuse(base, r));
        }
        let allowance = match self.policy.authorize(&principal, &request, &self.ownership) {
            Ok(a) => a,
            Err(r) => return Err(self.refuse(base, r)),
        };
        if let Err(r) = self.settled(&request) {
            return Err(self.refuse(base, r));
        }
        if allowance == Allowance::NeedsGrant {
            // The receipt names the grant by its hash only; the token itself
            // is never written anywhere.
            let token = request.grant.clone().unwrap_or_default();
            let now = (self.now)();
            let generation = self
                .ownership
                .get(&request.resource)
                .map_or("", |managed| managed.created_by_request.as_str());
            match self
                .grants
                .verify(&token, &request, principal.id.as_str(), generation, now)
            {
                Ok(used) => base.grant = Some(GrantRecord::new(&token, Some(used))),
                Err(r) => {
                    base.grant = Some(GrantRecord::new(&token, None));
                    return Err(self.refuse(base, r));
                }
            }
        }
        if request.op.class() == ActionClass::Create {
            match self.backend.exists(&request.resource).await {
                Ok(false) => {}
                Ok(true) => {
                    let r = Refusal::new(
                        RefusalCode::AlreadyExists,
                        "a resource with that id already exists on the NAS",
                    );
                    return Err(self.refuse(base, r));
                }
                Err(r) => return Err(self.refuse(base, r)),
            }
        }
        Ok((principal, request, base))
    }

    /// Handle one request, given as JSON, from `identity`.
    pub async fn handle(&mut self, identity: &TransportIdentity, json: &str) -> Response {
        let (principal, request, mut base) = match self.admit(identity, json).await {
            Ok(admitted) => admitted,
            Err(response) => return response,
        };
        let class = request.op.class();

        // Reserve before dispatch. Only the backend's quota calculation
        // sees the previous snapshot, so cancellation cannot lose custody.
        let previous = match self.prepare_ownership(&request, &principal.id).await {
            Ok(view) => view,
            Err(r) => return self.refuse(base, r),
        };

        let cleanup_volumes = if matches!(request.op, crate::action::Action::ComposeRemove) {
            self.ownership
                .get(&request.resource)
                .map_or_else(Vec::new, crate::nas::compose::cleanup_volumes)
        } else {
            Vec::new()
        };
        let intent = Entry {
            cleanup_volumes,
            phase: Phase::Intent,
            ok: true,
            ..base.clone()
        };
        if let Err(r) = self.record(intent) {
            // Nothing reached the NAS. A failed restoration
            // leaves the pending record in place for operator review.
            if restores_mark(&request.op)
                && let Some(snapshot) = previous
            {
                let _ = self.replace_ownership(snapshot);
            }
            return Response {
                schema: SCHEMA_VERSION,
                request_id: base.request_id,
                outcome: Outcome::Refused { refusal: r },
                receipt: None,
            };
        }

        let view = previous.as_ref().unwrap_or(&self.ownership);
        let managed = view.get(&request.resource).cloned();
        let mut result = self
            .backend
            .execute(Context {
                principal: &principal,
                request: &request,
                managed: managed.as_ref(),
                ownership: view,
                headroom: None,
            })
            .await;

        if let (Some(previous), Err(r)) = (previous, &result)
            && r.create_not_sent
            && let Err(save_error) = self.replace_ownership(previous)
        {
            result = Err(save_error);
        }

        let result = result.and_then(|done| {
            self.apply_ownership(
                &request,
                class,
                principal.id.clone(),
                managed.as_ref(),
                &done,
            )?;
            Ok(done.result)
        });

        if let Ok(value) = &result {
            base.log_read = base.log_read.map(|asked| asked.returned(value));
        }

        let (outcome, ok, refusal) = match result {
            Ok(value) => (Outcome::Ok { result: value }, true, None),
            Err(r) => (Outcome::Failed { refusal: r.clone() }, false, Some(r)),
        };
        let receipt = match self.record(Entry {
            phase: Phase::Outcome,
            ok,
            refusal,
            ..base.clone()
        }) {
            Ok(hash) => Some(hash),
            Err(_) => {
                return Response {
                    schema: SCHEMA_VERSION,
                    request_id: base.request_id,
                    outcome: Outcome::Failed {
                        refusal: Refusal::new(
                            RefusalCode::BackendError,
                            "outcome audit failed; action may have completed, reconcile before retrying",
                        ),
                    },
                    receipt: None,
                };
            }
        };
        Response {
            schema: SCHEMA_VERSION,
            request_id: base.request_id,
            outcome,
            receipt,
        }
    }

    fn new_record(
        &self,
        request: &Request,
        owner: crate::principal::PrincipalId,
        backend_id: Option<String>,
    ) -> Managed {
        let template = match &request.op {
            crate::action::Action::VmCreate(p) => Some(p.template.clone()),
            crate::action::Action::ComposeCreate(p) => Some(p.template.clone()),
            _ => None,
        };
        Managed {
            resource: request.resource.clone(),
            owner,
            backend_id,
            template,
            created_at: (self.now)(),
            created_by_request: request.request_id.clone(),
        }
    }

    /// Check that the NAS can carry the request and write down what it is
    /// about to change. Before the intent, so a refusal here leaves nothing to
    /// reconcile. Returns the record as it was, if it changed.
    async fn prepare_ownership(
        &mut self,
        request: &Request,
        owner: &crate::principal::PrincipalId,
    ) -> Result<Option<Ownership>, Refusal> {
        let reserved = self.backend.reserve(request, &self.ownership).await?;
        if request.op.class() == ActionClass::Create {
            let mut next = self.ownership.clone();
            next.insert(self.new_record(request, owner.clone(), None))?;
            if let Some(size) = reserved {
                let _ = next.reservations.insert(request.resource.to_string(), size);
            }
            return self.replace_ownership(next).map(Some);
        }
        if matches!(request.op, crate::action::Action::VmRetire)
            && let Some(id) = self
                .ownership
                .get(&request.resource)
                .and_then(|m| m.backend_id.clone())
        {
            let mut next = self.ownership.clone();
            let _ = next.retiring_vms.insert(id);
            return self.replace_ownership(next).map(Some);
        }
        if marks_vm(&request.op) {
            let mut next = self.ownership.clone();
            let _ = next
                .unsettled_vms
                .insert(request.resource.id.clone(), request.request_id.clone());
            return self.replace_ownership(next).map(Some);
        }
        // A start keeps the revision, so it is on record as an
        // update to the one the project already has.
        let target = match &request.op {
            crate::action::Action::ComposeUpdate(p) => Some(p.template.clone()),
            crate::action::Action::ComposeStart => self
                .ownership
                .get(&request.resource)
                .and_then(|m| m.template.clone()),
            _ => None,
        };
        if let Some(template) = target {
            let mut next = self.ownership.clone();
            let _ = next.updating_projects.insert(
                request.resource.id.clone(),
                PendingUpdate {
                    request: request.request_id.clone(),
                    template,
                    reserved,
                    start: matches!(request.op, crate::action::Action::ComposeStart),
                },
            );
            return self.replace_ownership(next).map(Some);
        }
        Ok(None)
    }

    /// Record a proven update: the project's new identity and revision.
    fn settle_update(
        &mut self,
        request: &Request,
        template: &CanonicalId,
        binding: Option<String>,
    ) -> Result<(), Refusal> {
        let mut next = self.ownership.clone();
        if let Some(size) = next
            .updating_projects
            .remove(&request.resource.id)
            .and_then(|pending| pending.reserved)
        {
            let _ = next.reservations.insert(request.resource.to_string(), size);
        }
        if let Some(record) = next.managed.get_mut(&request.resource.to_string()) {
            record.backend_id = binding;
            record.template = Some(template.clone());
        }
        self.replace_ownership(next).map(drop)
    }

    fn replace_ownership(&mut self, next: Ownership) -> Result<Ownership, Refusal> {
        if let Some(file) = &self.ownership_file {
            file.save(&next).map_err(|e| {
                Refusal::new(
                    RefusalCode::BackendError,
                    format!("the ownership record could not be saved: {e}"),
                )
            })?;
        }
        Ok(std::mem::replace(&mut self.ownership, next))
    }

    fn apply_ownership(
        &mut self,
        request: &Request,
        class: ActionClass,
        owner: crate::principal::PrincipalId,
        managed: Option<&Managed>,
        done: &Done,
    ) -> Result<(), Refusal> {
        let removes = matches!(
            request.op,
            crate::action::Action::VmRetire | crate::action::Action::ComposeRemove
        );
        if class == ActionClass::Create {
            let mut next = self.ownership.clone();
            let key = request.resource.to_string();
            let reserved = next.reservations.remove(&key);
            let _ = next.remove(&request.resource);
            next.insert(self.new_record(request, owner, done.backend_id.clone()))?;
            if let Some(size) = reserved {
                let _ = next.reservations.insert(key, size);
            }
            if matches!(request.op, crate::action::Action::VmCreate(_))
                && let Ok(size) =
                    serde_json::from_value::<crate::ownership::VmAllocation>(done.result.clone())
            {
                let _ = next
                    .vm_allocations
                    .insert(request.resource.id.clone(), size);
            }
            let _ = self.replace_ownership(next)?;
        } else if let crate::action::Action::ComposeUpdate(p) = &request.op {
            self.settle_update(request, &p.template, done.backend_id.clone())?;
        } else if matches!(request.op, crate::action::Action::ComposeStart) {
            let mut next = self.ownership.clone();
            let _ = next.updating_projects.remove(&request.resource.id);
            let _ = self.replace_ownership(next)?;
        } else if marks_vm(&request.op) {
            let mut next = self.ownership.clone();
            let _ = next.unsettled_vms.remove(&request.resource.id);
            let _ = self.replace_ownership(next)?;
        } else if removes && managed.is_some() {
            let mut next = self.ownership.clone();
            let _ = next.remove(&request.resource);
            let _ = self.replace_ownership(next)?;
        }
        Ok(())
    }
}
