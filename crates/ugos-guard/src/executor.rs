//! Validate, authorize, act and record, in that order.
//!
//! An [`Executor`] handles one request at a time through `&mut self`. A guard
//! process that serves several callers must hold an exclusive lock on its
//! state directory for the whole of [`Executor::handle`], so two requests
//! never decide against the same ownership record at once.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::action::ActionClass;
use crate::audit::{AuditLog, Entry, Phase};
use crate::backend::{Backend, Context, Done};
use crate::grant::{GrantRecord, GrantUse};
use crate::ownership::{Managed, Ownership, OwnershipFile};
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

        if self.audit.seen(request.request_id.as_str()) {
            let r = Refusal::new(RefusalCode::Replay, "the request id was already used");
            return Err(self.refuse(base, r));
        }
        let allowance = match self.policy.authorize(&principal, &request, &self.ownership) {
            Ok(a) => a,
            Err(r) => return Err(self.refuse(base, r)),
        };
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
        let (principal, request, base) = match self.admit(identity, json).await {
            Ok(admitted) => admitted,
            Err(response) => return response,
        };
        let class = request.op.class();

        // A create is written down before the NAS is asked, so a crash or a
        // failed save after the NAS made the resource can never leave it on
        // the NAS with no owner on record. The reservation has no backend id
        // until the create succeeds; it lives on disk only, so quota checks
        // in the backend do not count the new resource twice.
        if class == ActionClass::Create
            && let Err(r) = self.save_reservation(&request, &principal.id)
        {
            return self.refuse(base, r);
        }

        let intent = Entry {
            phase: Phase::Intent,
            ok: true,
            ..base.clone()
        };
        if let Err(r) = self.record(intent) {
            // Without an intent receipt nothing is attempted.
            return Response {
                schema: SCHEMA_VERSION,
                request_id: base.request_id,
                outcome: Outcome::Refused { refusal: r },
                receipt: None,
            };
        }

        let managed = self.ownership.get(&request.resource).cloned();
        let result = self
            .backend
            .execute(Context {
                principal: &principal,
                request: &request,
                managed: managed.as_ref(),
                ownership: &self.ownership,
            })
            .await;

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

        if result.is_err()
            && class == ActionClass::Create
            && let Some(file) = &self.ownership_file
        {
            // Drop the reservation again. Should this fail, the reservation
            // stays: an owned record with no backend id, for the operator to
            // reconcile, which is the safe way to be wrong.
            let _ = file.save(&self.ownership);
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

    fn save_reservation(
        &self,
        request: &Request,
        owner: &crate::principal::PrincipalId,
    ) -> Result<(), Refusal> {
        let Some(file) = &self.ownership_file else {
            return Ok(());
        };
        let mut reserved = self.ownership.clone();
        reserved.insert(self.new_record(request, owner.clone(), None))?;
        file.save(&reserved).map_err(|e| {
            Refusal::new(
                RefusalCode::BackendError,
                format!("the ownership record could not be saved, so nothing was created: {e}"),
            )
        })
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
        let changed = if class == ActionClass::Create {
            let record = self.new_record(request, owner, done.backend_id.clone());
            self.ownership.insert(record)?;
            true
        } else if removes && managed.is_some() {
            let _ = self.ownership.remove(&request.resource);
            true
        } else {
            false
        };
        if changed && let Some(file) = &self.ownership_file {
            file.save(&self.ownership).map_err(|e| {
                Refusal::new(
                    RefusalCode::BackendError,
                    format!("the ownership record could not be saved: {e}"),
                )
            })?;
        }
        Ok(())
    }
}
