//! Turn a checked template into the Compose file UGOS is given.
//!
//! The file is written as JSON. JSON is valid YAML, so Compose reads it, and
//! `serde_json` quotes every string, so no value from a template can break
//! out of its field or add a key. Compose also interpolates `$NAME` from the
//! environment of whatever runs it on the NAS; every `$` is doubled so
//! nothing from the NAS's environment can reach a container.
//!
//! Only the keys below are ever written. Each service gets the guard's own
//! hardening (`no-new-privileges`, no restart, limits) and nothing else.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::spec::ProjectTemplate;

/// Label keys the guard writes on what it creates. They help a person tell
/// guard-made objects apart in the web UI; they prove nothing, since anyone
/// with the web UI can set the same labels.
pub const LABEL_OWNER: &str = "io.ugos-guard.owner";
/// See [`LABEL_OWNER`].
pub const LABEL_PROJECT: &str = "io.ugos-guard.project";
/// See [`LABEL_OWNER`].
pub const LABEL_TEMPLATE: &str = "io.ugos-guard.template";

/// The key of the project's one network inside the Compose file.
pub const NETWORK_KEY: &str = "isolated";

/// The every-key-the-guard-may-write list for a service, for tests and for
/// anyone auditing the renderer.
pub const SERVICE_KEYS: &[&str] = &[
    "image",
    "pull_policy",
    "command",
    "environment",
    "volumes",
    "ports",
    "networks",
    "cpus",
    "mem_limit",
    "pids_limit",
    "security_opt",
    "logging",
    "restart",
    "labels",
];

/// The names of everything an instance of a template creates on the NAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names {
    /// The Compose project name.
    pub project: String,
    /// The owning principal.
    pub owner: String,
    /// The template id.
    pub template: String,
    /// The template the project was created from. The network and volumes
    /// keep its label across updates: Compose offers to recreate a volume,
    /// losing its data, when the volume's definition changes.
    pub origin: String,
    /// The Docker network name.
    pub network: String,
    /// Docker volume name per template volume name.
    pub volumes: BTreeMap<String, String>,
}

fn escape(text: &str) -> String {
    text.replace('$', "$$")
}

fn cpus(millis: u32) -> String {
    format!("{}.{:03}", millis / 1000, millis % 1000)
}

fn labels(names: &Names, template: &str) -> Value {
    json!({
        LABEL_OWNER: escape(&names.owner),
        LABEL_PROJECT: escape(&names.project),
        LABEL_TEMPLATE: escape(template),
    })
}

/// Render the Compose file for one instance of `template`.
///
/// `template` must have passed [`ProjectTemplate::validate`], and `ports`
/// must come from [`super::spec::assign_ports`]: this function trusts both.
/// Compose is always told to fail rather than pull an image.
#[must_use]
pub fn render(template: &ProjectTemplate, names: &Names, ports: &BTreeMap<String, u16>) -> String {
    let mut services = Map::new();
    for (name, spec) in &template.services {
        let mut svc = Map::new();
        let _ = svc.insert("image".into(), json!(spec.image));
        let _ = svc.insert("pull_policy".into(), json!("never"));
        if !spec.command.is_empty() {
            let args: Vec<String> = spec.command.iter().map(|a| escape(a)).collect();
            let _ = svc.insert("command".into(), json!(args));
        }
        if !spec.environment.is_empty() {
            let env: BTreeMap<&str, String> = spec
                .environment
                .iter()
                .map(|(k, v)| (k.as_str(), escape(v)))
                .collect();
            let _ = svc.insert("environment".into(), json!(env));
        }
        if !spec.mounts.is_empty() {
            let mounts: Vec<Value> = spec
                .mounts
                .iter()
                .map(|m| {
                    json!({
                        "type": "volume",
                        "source": m.volume,
                        "target": m.target,
                        "read_only": m.read_only,
                    })
                })
                .collect();
            let _ = svc.insert("volumes".into(), json!(mounts));
        }
        if !spec.ports.is_empty() {
            let published: Vec<Value> = spec
                .ports
                .iter()
                .filter_map(|p| {
                    ports.get(&p.name).map(|host| {
                        json!({
                            "target": p.container,
                            "published": host.to_string(),
                            "protocol": p.protocol.as_str(),
                        })
                    })
                })
                .collect();
            let _ = svc.insert("ports".into(), json!(published));
        }
        let _ = svc.insert("networks".into(), json!([NETWORK_KEY]));
        let _ = svc.insert("cpus".into(), json!(cpus(spec.cpu_millis)));
        let _ = svc.insert("mem_limit".into(), json!(format!("{}m", spec.memory_mib)));
        let _ = svc.insert("pids_limit".into(), json!(spec.pids_limit));
        let _ = svc.insert("security_opt".into(), json!(["no-new-privileges:true"]));
        let _ = svc.insert("restart".into(), json!("no"));
        let _ = svc.insert(
            "logging".into(),
            json!({"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}),
        );
        let _ = svc.insert("labels".into(), labels(names, &names.template));
        let _ = services.insert(name.clone(), Value::Object(svc));
    }

    let volumes: Map<String, Value> = template
        .volumes
        .keys()
        .filter_map(|key| {
            names.volumes.get(key).map(|docker_name| {
                (
                    key.clone(),
                    json!({"name": docker_name, "labels": labels(names, &names.origin)}),
                )
            })
        })
        .collect();

    let mut doc = Map::new();
    let _ = doc.insert("name".into(), json!(names.project));
    let _ = doc.insert("services".into(), Value::Object(services));
    let _ = doc.insert(
        "networks".into(),
        json!({
            NETWORK_KEY: {
                "name": names.network,
                "driver": "bridge",
                "internal": template.internal_network,
                "labels": labels(names, &names.origin),
            }
        }),
    );
    if !volumes.is_empty() {
        let _ = doc.insert("volumes".into(), Value::Object(volumes));
    }
    // Serialising a map of strings, numbers and booleans cannot fail.
    serde_json::to_string_pretty(&Value::Object(doc)).unwrap_or_default()
}
