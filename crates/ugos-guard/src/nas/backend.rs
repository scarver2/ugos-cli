//! The backend that turns allowed requests into calls on the NAS.
//!
//! [`UgosBackend`] dispatches by [`Action`] to the area modules and adds
//! nothing of its own: no extra flags, no fallback endpoint. The match over
//! [`Action`] is exhaustive on purpose, so a new action does not compile
//! until someone decides where it goes.
//!
//! [`ConnectOnUse`] wraps it for the guard binary. It signs in only when a
//! request actually needs the NAS, so a refused request, an inventory (which
//! is answered from the guard's own record) or a request for a disabled area
//! never reads the credentials file or opens a connection.

use std::future::Future;
use std::pin::Pin;

use serde_json::{Value, json};
use tokio::sync::OnceCell;
use ugos_client::UgosClient;
use ugos_client::ops::telemetry;

use crate::action::Action;
use crate::backend::{Backend, Context, Done, Headroom};
use crate::capacity::{self, CapacityConfig, Reservation};
use crate::config::NasTarget;
use crate::id::{ResourceKind, ResourceRef};
use crate::nas::compose::{self, ComposeConfig};
use crate::nas::read;
use crate::nas::vm::{self, VmConfig};
use crate::ownership::Ownership;
use crate::refusal::{Refusal, RefusalCode};
use crate::request::Request;

/// The backend that talks to one NAS through `ugos-client`.
#[derive(Debug, Clone)]
pub struct UgosBackend {
    /// The signed-in session. Only the guard holds it.
    pub client: UgosClient,
    /// The VM area's configuration.
    pub vm: VmConfig,
    /// The Compose area's configuration.
    pub compose: ComposeConfig,
    /// Limits for everything managed together.
    pub capacity: Option<CapacityConfig>,
}

/// The areas of the NAS the actions fall into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Area {
    /// Inventory, answered from the ownership record without the NAS.
    Record,
    /// Host-wide reads.
    Host,
    /// Virtual machines.
    Vm,
    /// Compose projects.
    Compose,
}

const fn area(action: &Action) -> Area {
    match action {
        Action::InventoryList(_) => Area::Record,
        Action::DiagnosticsRun | Action::TelemetrySnapshot => Area::Host,
        Action::VmCreate(_)
        | Action::VmStart
        | Action::VmStop(_)
        | Action::VmSnapshot
        | Action::VmRevert(_)
        | Action::VmRetire => Area::Vm,
        Action::ComposeCreate(_)
        | Action::ComposeUpdate(_)
        | Action::ComposeStart
        | Action::ComposeStop
        | Action::ComposeRestart
        | Action::ComposeStatus
        | Action::ComposeLogs(_)
        | Action::ComposeRemove => Area::Compose,
    }
}

fn disabled(what: &str) -> Refusal {
    Refusal::new(
        RefusalCode::BackendError,
        format!("{what} actions are disabled in this guard's configuration"),
    )
}

/// Refuse an area the operator left switched off, before the NAS is asked.
fn check_enabled(area: Area, vm: &VmConfig, compose: &ComposeConfig) -> Result<(), Refusal> {
    match area {
        Area::Vm if !vm.enabled => Err(disabled("vm")),
        Area::Compose if !compose.enabled => Err(disabled("compose")),
        _ => Ok(()),
    }
}

/// The area a resource kind can be looked up in, if any.
fn lookup_area(resource: &ResourceRef) -> Result<Area, Refusal> {
    match resource.kind {
        ResourceKind::Vm => Ok(Area::Vm),
        ResourceKind::ComposeProject => Ok(Area::Compose),
        _ => Err(Refusal::new(
            RefusalCode::InvalidRequest,
            "the guard cannot look up that kind of resource",
        )),
    }
}

/// The principal's own managed resources of `kind`, from the record.
///
/// Only what the guard created for this principal is listed. Nothing on the
/// NAS is consulted, so an unmanaged resource can never appear here.
#[must_use]
pub fn inventory(ctx: &Context<'_>, kind: ResourceKind) -> Value {
    let items: Vec<Value> = ctx
        .ownership
        .owned_by(&ctx.principal.id)
        .filter(|m| {
            m.resource.kind == kind
                && m.backend_id.is_some()
                && ctx.ownership.pending_update(&m.resource).is_none()
        })
        .map(|m| {
            json!({
                "id": m.resource.id,
                "template": m.template,
                "created_at": m.created_at,
            })
        })
        .collect();
    json!({ "kind": kind, "items": items })
}

/// Takes new readings and does the whole check again.
#[derive(Debug)]
struct Again<'a> {
    backend: &'a UgosBackend,
    request: &'a Request,
    ownership: &'a Ownership,
}

impl Headroom for Again<'_> {
    fn check(&self) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + Send + '_>> {
        Box::pin(async {
            self.backend
                .reserve(self.request, self.ownership)
                .await
                .map(drop)
        })
    }
}

impl Backend for UgosBackend {
    async fn exists(&self, resource: &ResourceRef) -> Result<bool, Refusal> {
        let area = lookup_area(resource)?;
        check_enabled(area, &self.vm, &self.compose)?;
        match area {
            Area::Vm => vm::exists(&self.client, &self.vm, &resource.id).await,
            _ => compose::exists(&self.client, &self.compose, &resource.id).await,
        }
    }

    async fn reserve(
        &self,
        request: &Request,
        ownership: &Ownership,
    ) -> Result<Option<Reservation>, Refusal> {
        check_enabled(area(&request.op), &self.vm, &self.compose)?;
        let limits = self.capacity.as_ref();
        let Some(plan) = capacity::plan(limits, &self.vm, &self.compose, request, ownership)?
        else {
            return Ok(None);
        };
        let age = limits.map_or(0, |c| c.max_age_seconds);
        let snapshot = telemetry::guarded_snapshot(&self.client, age).await;
        plan.headroom(&snapshot, crate::executor::system_now())?;
        Ok(plan.reservation)
    }

    async fn execute(&self, ctx: Context<'_>) -> Result<Done, Refusal> {
        let area = area(&ctx.request.op);
        check_enabled(area, &self.vm, &self.compose)?;
        let again = Again {
            backend: self,
            request: ctx.request,
            ownership: ctx.ownership,
        };
        let ctx = Context {
            headroom: Some(&again),
            ..ctx
        };
        match (&ctx.request.op, area) {
            (Action::InventoryList(p), _) => Ok(Done::result(inventory(&ctx, p.kind))),
            (Action::DiagnosticsRun, _) => {
                read::diagnostics(&self.client, ctx).await.map(Done::result)
            }
            (Action::TelemetrySnapshot, _) => {
                read::telemetry(&self.client, ctx).await.map(Done::result)
            }
            (_, Area::Vm) => vm::execute(&self.client, &self.vm, ctx).await,
            (_, _) => compose::execute(&self.client, &self.compose, ctx).await,
        }
    }
}

// The general-purpose user model may default missing status flags. Require
// explicit evidence before deserializing the session and applying policy.
fn session_matches(target: &NasTarget, evidence: Value, now: u64) -> bool {
    now != 0
        && evidence["uid"].is_i64()
        && evidence["disabled"].is_boolean()
        && evidence["is_expired"].is_boolean()
        && matches!(evidence["expire_time"].as_i64(), Some(-1 | 2..))
        && serde_json::from_value(evidence)
            .is_ok_and(|account| target.account.check(&account, now).is_ok())
}

/// [`UgosBackend`] that signs in on first use.
#[derive(Debug)]
pub struct ConnectOnUse {
    target: NasTarget,
    vm: VmConfig,
    compose: ComposeConfig,
    capacity: Option<CapacityConfig>,
    inner: OnceCell<UgosBackend>,
}

impl ConnectOnUse {
    /// A backend for `target` that has not signed in yet.
    #[must_use]
    pub const fn new(
        target: NasTarget,
        vm: VmConfig,
        compose: ComposeConfig,
        capacity: Option<CapacityConfig>,
    ) -> Self {
        Self {
            target,
            vm,
            compose,
            capacity,
            inner: OnceCell::const_new(),
        }
    }

    /// The signed-in backend, signing in now if needed.
    ///
    /// The refusal names no path, host or account: the requester learns that
    /// the guard could not reach the NAS, not how the guard is set up.
    async fn connected(&self) -> Result<&UgosBackend, Refusal> {
        self.inner
            .get_or_try_init(|| async {
                let unusable = || {
                    Refusal::new(
                        RefusalCode::BackendError,
                        "the guard's NAS sign-in is not usable",
                    )
                };
                let tls = self.target.tls().map_err(|_| unusable())?;
                let creds = self.target.credentials().map_err(|_| unusable())?;
                let client = UgosClient::connect(&self.target.host, self.target.port, creds, &tls)
                    .await
                    .map_err(|_| {
                        Refusal::new(
                            RefusalCode::BackendError,
                            "the guard could not reach or sign in to the NAS",
                        )
                    })?;
                let client = client.without_reauthentication();
                let evidence: Value = client
                    .get("user/current/user")
                    .await
                    .map_err(|_| unusable())?;
                if !session_matches(&self.target, evidence, crate::executor::system_now()) {
                    return Err(unusable());
                }
                Ok(UgosBackend {
                    client,
                    vm: self.vm.clone(),
                    compose: self.compose.clone(),
                    capacity: self.capacity.clone(),
                })
            })
            .await
    }
}

impl Backend for ConnectOnUse {
    async fn exists(&self, resource: &ResourceRef) -> Result<bool, Refusal> {
        check_enabled(lookup_area(resource)?, &self.vm, &self.compose)?;
        self.connected().await?.exists(resource).await
    }

    async fn reserve(
        &self,
        request: &Request,
        ownership: &Ownership,
    ) -> Result<Option<Reservation>, Refusal> {
        // Whatever the guard's own files already rule out needs no sign-in.
        if !capacity::grows(&request.op) {
            return Ok(None);
        }
        check_enabled(area(&request.op), &self.vm, &self.compose)?;
        let limits = self.capacity.as_ref();
        let _ = capacity::plan(limits, &self.vm, &self.compose, request, ownership)?;
        self.connected().await?.reserve(request, ownership).await
    }

    async fn execute(&self, ctx: Context<'_>) -> Result<Done, Refusal> {
        if let Action::InventoryList(p) = &ctx.request.op {
            return Ok(Done::result(inventory(&ctx, p.kind)));
        }
        check_enabled(area(&ctx.request.op), &self.vm, &self.compose)?;
        let connected = if matches!(
            ctx.request.op,
            Action::DiagnosticsRun | Action::TelemetrySnapshot
        ) {
            tokio::time::timeout(std::time::Duration::from_secs(2), self.connected())
                .await
                .map_err(|_| {
                    Refusal::new(RefusalCode::BackendError, "report sign-in timed out")
                })??
        } else {
            self.connected().await?
        };
        connected.execute(ctx).await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::collections::BTreeSet;

    use super::*;
    use crate::action::InventoryList;
    use crate::id::CanonicalId;
    use crate::ownership::{Managed, Ownership};
    use crate::principal::{Principal, Role};
    use crate::request::Request;

    fn id(s: &str) -> CanonicalId {
        CanonicalId::parse(s).unwrap()
    }

    #[test]
    fn only_complete_current_session_evidence_passes() {
        let target = offline().target;
        let valid = json!({"username":"guard","uid":1007,"role":"users",
            "is_expired":false,"disabled":false,"expire_time":-1});
        assert!(session_matches(&target, valid.clone(), 100));
        for key in valid.as_object().unwrap().keys() {
            let mut incomplete = valid.clone();
            let _ = incomplete.as_object_mut().unwrap().remove(key);
            assert!(!session_matches(&target, incomplete, 100));
        }
        for (field, value) in [
            ("username", json!("other")),
            ("role", json!("admin")),
            ("uid", json!(1008)),
            ("disabled", json!(true)),
            ("is_expired", json!(true)),
            ("expire_time", json!(100)),
            ("expire_time", json!(0)),
            ("expire_time", json!(-2)),
        ] {
            let mut bad = valid.clone();
            bad[field] = value;
            assert!(!session_matches(&target, bad, 100));
        }
    }

    fn offline() -> ConnectOnUse {
        ConnectOnUse::new(
            NasTarget {
                host: "nas.invalid".into(),
                port: 9443,
                fingerprint: "00".repeat(32),
                account: serde_json::from_value(
                    json!({"username": "guard", "uid": 1007, "role": "users"}),
                )
                .unwrap(),
                credentials_file: "/nonexistent/credentials.json".into(),
            },
            VmConfig::default(),
            ComposeConfig::default(),
            None,
        )
    }

    fn principal(name: &str) -> Principal {
        Principal {
            id: id(name),
            roles: BTreeSet::from([Role::Observer]),
        }
    }

    fn managed(kind: ResourceKind, name: &str, owner: &str) -> Managed {
        Managed {
            resource: ResourceRef::new(kind, id(name)),
            owner: id(owner),
            backend_id: Some(format!("nas-{name}")),
            template: Some(id("tmpl")),
            created_at: 7,
            created_by_request: id("r0"),
        }
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn assert_send<T: Send>(_: &T) {}

    #[test]
    fn the_backend_futures_are_send() {
        // The trait asks for Send futures; this fails to compile otherwise.
        let backend = offline();
        let resource = ResourceRef::new(ResourceKind::Vm, id("a"));
        let fut = backend.exists(&resource);
        assert_send(&fut);
        drop(fut);
    }

    #[test]
    fn inventory_lists_only_the_callers_own_resources_of_the_kind() {
        let mut ownership = Ownership::default();
        ownership
            .insert(managed(ResourceKind::Vm, "mine", "worker-1"))
            .unwrap();
        ownership
            .insert(managed(ResourceKind::Vm, "theirs", "worker-2"))
            .unwrap();
        ownership
            .insert(managed(ResourceKind::ComposeProject, "stack", "worker-1"))
            .unwrap();
        let me = principal("worker-1");
        let request = Request {
            schema: 1,
            request_id: id("r1"),
            resource: ResourceRef::new(ResourceKind::Host, id("host")),
            op: Action::InventoryList(InventoryList {
                kind: ResourceKind::Vm,
            }),
            grant: None,
        };
        let ctx = Context {
            principal: &me,
            request: &request,
            managed: None,
            ownership: &ownership,
            headroom: None,
        };
        let done = block_on(offline().execute(ctx)).unwrap();
        assert_eq!(
            done.result,
            json!({"kind": "vm", "items": [{"id": "mine", "template": "tmpl", "created_at": 7}]})
        );
        // The NAS's own id stays inside the guard.
        assert!(!done.result.to_string().contains("nas-mine"));
    }

    #[test]
    fn a_disabled_area_is_refused_without_signing_in() {
        let backend = offline();
        let resource = ResourceRef::new(ResourceKind::Vm, id("a"));
        let refusal = block_on(backend.exists(&resource)).unwrap_err();
        assert_eq!(refusal.code, RefusalCode::BackendError);
        assert!(refusal.message.contains("disabled"));
        assert!(backend.inner.get().is_none());
    }

    #[test]
    fn the_second_look_asks_the_nas_again() {
        // Nothing listens on port 1 of this machine, so no reading arrives.
        let creds = ugos_client::auth::Credentials {
            username: "guard".into(),
            password: "x".into(),
            otp: None,
            otp_secret: None,
        };
        let session = serde_json::from_value(json!({"token": "x"}));
        let client = UgosClient::from_session(
            "127.0.0.1",
            1,
            creds,
            session.unwrap(),
            &ugos_client::TlsPolicy::Insecure,
        )
        .unwrap();
        let limits = json!({"max_memory_mib": 4, "max_cpu_millis": 4,
            "memory_reserve_mib": 1, "free_percent": 20,
            "vm_overhead_mib": 1, "service_storage_mib": 32,
            "compose_volume": "volume1", "volumes": {"volume1": 4}});
        let mut backend = UgosBackend {
            client,
            vm: serde_json::from_value(json!({"enabled": true})).unwrap(),
            compose: ComposeConfig::default(),
            capacity: Some(serde_json::from_value(limits).unwrap()),
        };
        let mut request = Request {
            schema: 1,
            request_id: id("r1"),
            resource: ResourceRef::new(ResourceKind::Vm, id("a")),
            op: Action::VmStart,
            grant: None,
        };
        let empty = Ownership::default();
        let look = |backend: &UgosBackend, request: &Request, ownership: &Ownership| {
            block_on(
                Again {
                    backend,
                    request,
                    ownership,
                }
                .check(),
            )
        };
        let refusal = look(&backend, &request, &empty).unwrap_err();
        assert_eq!(refusal.code, RefusalCode::BackendError);
        assert!(refusal.message.contains("memory"), "{refusal}");
        // It looks at the record it was handed, before any reading.
        let mut unknown = Ownership::default();
        unknown
            .insert(managed(ResourceKind::Vm, "b", "worker-1"))
            .unwrap();
        let refusal = look(&backend, &request, &unknown).unwrap_err();
        assert_eq!(refusal.code, RefusalCode::Conflict);
        // Without limits it refuses as well, but not what cannot grow.
        backend.capacity = None;
        assert!(look(&backend, &request, &empty).is_err());
        request.op = Action::VmRetire;
        look(&backend, &request, &unknown).unwrap();
    }

    #[test]
    fn growth_the_guards_own_files_rule_out_needs_no_sign_in() {
        let vm: VmConfig = serde_json::from_value(json!({"enabled": true})).unwrap();
        let limits = json!({"max_memory_mib": 1, "max_cpu_millis": 1,
            "memory_reserve_mib": 1, "free_percent": 20,
            "vm_overhead_mib": 1, "service_storage_mib": 32,
            "compose_volume": "volume1", "volumes": {"volume1": 1}});
        let limits: CapacityConfig = serde_json::from_value(limits).unwrap();
        let mut full = Ownership::default();
        full.insert(managed(ResourceKind::Vm, "a", "worker-1"))
            .unwrap();
        let size = json!({"memory_mib": 2, "cpu_millis": 1, "storage_mib": 1,
            "volumes_mib": 0, "overhead_mib": 0, "snapshots": 0, "volume": "volume1"});
        let size: Reservation = serde_json::from_value(size).unwrap();
        let _ = full.reservations.insert("vm:a".into(), size);
        let request = |op| Request {
            schema: 1,
            request_id: id("r1"),
            resource: ResourceRef::new(ResourceKind::Vm, id("a")),
            op,
            grant: None,
        };
        for (vm, limits, op, code) in [
            (&vm, None, Action::VmStart, Some(RefusalCode::BackendError)),
            (
                &vm,
                Some(&limits),
                Action::VmStart,
                Some(RefusalCode::QuotaExceeded),
            ),
            (
                &VmConfig::default(),
                Some(&limits),
                Action::VmStart,
                Some(RefusalCode::BackendError),
            ),
            (&vm, None, Action::VmRetire, None),
        ] {
            let backend = ConnectOnUse::new(
                offline().target,
                vm.clone(),
                ComposeConfig::default(),
                limits.cloned(),
            );
            let out = block_on(backend.reserve(&request(op), &full));
            assert_eq!(out.as_ref().err().map(|r| r.code), code, "{out:?}");
            assert!(
                out.err()
                    .is_none_or(|r| !r.message.contains("sign-in") && !r.message.contains("reach"))
            );
            assert!(backend.inner.get().is_none());
        }
    }

    #[test]
    fn an_unusable_sign_in_names_no_path() {
        let backend = ConnectOnUse::new(
            offline().target,
            serde_json::from_value(json!({"enabled": true})).unwrap(),
            ComposeConfig::default(),
            None,
        );
        let resource = ResourceRef::new(ResourceKind::Vm, id("a"));
        let refusal = block_on(backend.exists(&resource)).unwrap_err();
        assert_eq!(refusal.code, RefusalCode::BackendError);
        assert!(!refusal.message.contains("/nonexistent"));
        assert!(!refusal.message.contains("nas.invalid"));
    }

    #[test]
    fn only_vms_and_compose_projects_can_be_looked_up() {
        let resource = ResourceRef::new(ResourceKind::Container, id("c"));
        let refusal = block_on(offline().exists(&resource)).unwrap_err();
        assert_eq!(refusal.code, RefusalCode::InvalidRequest);
    }
}
