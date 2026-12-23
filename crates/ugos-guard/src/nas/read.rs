//! Host-wide reads: the diagnostics report and the capacity snapshot.
//!
//! Both come from the same `ugos-client` code the unguarded `doctor` and
//! `system capacity` use. Guarded workload rows require a private ownership
//! binding and an exact NAS identifier match.

use std::collections::{BTreeMap, BTreeSet};

use crate::backend::Context;
use crate::id::{CanonicalId, ResourceKind, ResourceRef};
use crate::ownership::Ownership;
use serde_json::Value;
use ugos_client::UgosClient;
use ugos_client::ops::{doctor, telemetry};
use ugos_client::types::telemetry::DEFAULT_STALE_AFTER;
use ugos_client::types::telemetry::{CapacitySnapshot, Provider};

use crate::refusal::{Refusal, RefusalCode};

fn to_value(value: &impl serde::Serialize) -> Result<Value, Refusal> {
    serde_json::to_value(value).map_err(|_| {
        Refusal::new(
            RefusalCode::BackendError,
            "the report could not be serialised",
        )
    })
}

fn now() -> i64 {
    i64::try_from(crate::executor::system_now()).unwrap_or(i64::MAX)
}

#[derive(Default)]
struct Scope {
    vms: BTreeMap<String, String>,
    containers: BTreeMap<String, String>,
}

// Only this part of the private Compose binding is needed to scope reads.
// A reservation or a legacy name-only record supplies no authority.
#[derive(serde::Deserialize)]
struct Project {
    containers: BTreeMap<String, String>,
}

impl Scope {
    fn new(ownership: &Ownership, owner: &CanonicalId) -> Self {
        let mut scope = Self::default();
        let mut seen_vms = BTreeSet::new();
        let mut seen_containers = BTreeSet::new();
        for item in ownership.managed.values() {
            let Some(id) = item.backend_id.as_deref().filter(|id| !id.is_empty()) else {
                continue;
            };
            let allowed = &item.owner == owner && !ownership.is_protected(&item.resource);
            match item.resource.kind {
                ResourceKind::Vm => {
                    if !seen_vms.insert(id) {
                        let _ = scope.vms.remove(id);
                        continue;
                    }
                    if !allowed {
                        continue;
                    }
                    let _ = scope
                        .vms
                        .insert(id.to_owned(), item.resource.id.to_string());
                }
                ResourceKind::ComposeProject => {
                    if let Ok(project) = serde_json::from_str::<Project>(id) {
                        for (name, key) in project.containers {
                            if !seen_containers.insert(key.clone()) {
                                let _ = scope.containers.remove(&key);
                                continue;
                            }
                            if allowed
                                && [&name, &key].iter().all(|raw| {
                                    CanonicalId::parse(raw).is_ok_and(|value| {
                                        !ownership.is_protected(&ResourceRef::new(
                                            ResourceKind::Container,
                                            value,
                                        ))
                                    })
                                })
                            {
                                let _ = scope.containers.insert(key, name);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        scope
    }

    fn restrict(&self, snapshot: &mut CapacitySnapshot) {
        snapshot.vms.retain_mut(|vm| {
            let Some(id) = self.vms.get(&vm.id) else {
                return false;
            };
            vm.id.clone_from(id);
            vm.display_name.clone_from(id);
            true
        });
        snapshot.containers.retain_mut(|container| {
            let Some(name) = self.containers.get(&container.id) else {
                return false;
            };
            container.id.clone_from(name);
            container.display_name.clone_from(name);
            true
        });
        for source in &mut snapshot.providers {
            if matches!(
                source.provider,
                Provider::KvmOverview | Provider::DockerContainers | Provider::DockerContainerStats
            ) {
                source.records = None;
                if source.note.is_some() {
                    source.note = Some("workload details scoped to caller".into());
                }
            }
        }
    }
}

/// The read-only diagnostics report.
///
/// A check that could not run is part of the report, not an error, so this
/// fails only when the report cannot be turned into JSON.
///
/// # Errors
///
/// Refuses with [`RefusalCode::BackendError`] when serialisation fails.
pub async fn diagnostics(client: &UgosClient, ctx: Context<'_>) -> Result<Value, Refusal> {
    let scope = Scope::new(ctx.ownership, &ctx.principal.id);
    to_value(&doctor::scoped_report(client, now(), &scope.vms).await)
}

/// The capacity snapshot, with the default staleness threshold.
///
/// A source that could not be read is marked in the snapshot, not an error.
///
/// # Errors
///
/// Refuses with [`RefusalCode::BackendError`] when serialisation fails.
pub async fn telemetry(client: &UgosClient, ctx: Context<'_>) -> Result<Value, Refusal> {
    let mut snapshot = telemetry::guarded_snapshot(client, DEFAULT_STALE_AFTER).await;
    Scope::new(ctx.ownership, &ctx.principal.id).restrict(&mut snapshot);
    to_value(&snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use telemetry::{Reading, Readings};

    #[test]
    #[allow(clippy::unwrap_used)]
    fn workload_readings_require_exact_owned_unprotected_bindings() {
        let mut ledger = Ownership::default();
        let owner = CanonicalId::parse("worker").unwrap();
        for (kind, name, principal, backend) in [
            ("vm", "dev", "worker", json!("nas-1")),
            ("vm", "keep", "worker", json!("nas-2")),
            ("vm", "other", "another", json!("nas-3")),
            ("vm", "pending", "worker", Value::Null),
            ("vm", "dupe-a", "worker", json!("nas-4")),
            ("vm", "dupe-b", "another", json!("nas-4")),
            (
                "compose_project",
                "web",
                "worker",
                json!(r#"{"containers":{"web-app-1":"backend-1"}}"#),
            ),
            ("compose_project", "old", "worker", json!("legacy")),
        ] {
            ledger
                .insert(
                    serde_json::from_value(json!({
                        "resource":{"kind":kind,"id":name},"owner":principal,"backend_id":backend,
                        "created_at":1,"created_by_request":"r1"
                    }))
                    .unwrap(),
                )
                .unwrap();
        }
        let _ = ledger.protected.insert(ResourceRef::new(
            ResourceKind::Vm,
            CanonicalId::parse("keep").unwrap(),
        ));
        let ok = |answer| Reading {
            observed_at: 10,
            answer: Ok(answer),
        };
        let mut snapshot = telemetry::build(
            &Readings {
                task_manager: ok(json!({})),
                pools: ok(json!({"result":[]})),
                volumes: ok(json!({"result":[]})),
                kvm: ok(
                    json!({"vmList":[{"virName":"nas-1"},{"virName":"nas-2"},{"virName":"nas-3"},{"virName":"nas-4"},{"virName":"dev"}]}),
                ),
                containers: ok(
                    json!({"result":[{"containerId":"backend-1"},{"containerId":"foreign","name":"web-app-1"}]}),
                ),
                container_stats: ok(json!({"result":[]})),
            },
            120,
        );
        Scope::new(&ledger, &owner).restrict(&mut snapshot);
        assert_eq!(snapshot.vms.len(), 1);
        assert_eq!(snapshot.vms[0].id, "dev");
        assert_eq!(snapshot.containers.len(), 1);
        assert_eq!(snapshot.containers[0].id, "web-app-1");
        let encoded = telemetry::to_json(&snapshot);
        for private in ["backend-1", "nas-", "foreign"] {
            assert!(!encoded.contains(private));
        }
    }
}
