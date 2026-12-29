#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unused_async_trait_impl,
    clippy::needless_pass_by_value
)]

mod start;
mod update;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::sync::Mutex;

use serde_json::{Value, json};
use ugos_client::types::docker::ComposeProject;

use super::render::{NETWORK_KEY, SERVICE_KEYS, render};
use super::spec::{PortRange, image_repository};
use super::{
    ComposeConfig, Expected, ProjectApi, execute_with, exists_with, names, project_name,
    verify_identity, volume_name,
};
use crate::audit::{AuditLog, Entry, Phase};
use crate::backend::{Backend, Context, Done};
use crate::executor::{Executor, NoGrants, Outcome};
use crate::id::{CanonicalId, ResourceKind, ResourceRef};
use crate::ownership::Ownership;
use crate::policy::Policy;
use crate::principal::{IdentityMap, Principal, Role, TransportIdentity};
use crate::refusal::{Refusal, RefusalCode};

const NGINX: &str = "docker.io/library/nginx:1.27@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REDIS: &str = "docker.io/library/redis:7@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ROOT: &str = "/volume1/docker";

fn config_json() -> Value {
    json!({
        "enabled": true,
        "images": [NGINX, REDIS],
        "image_ids": {NGINX: update::image_id(NGINX), REDIS: update::image_id(REDIS)},
        "templates": {
            "web-cache": {
                "description": "a web server and a cache",
                "internal_network": false,
                "volumes": {"data": {"size_mib": 512}},
                "services": {
                    "web": {
                        "image": NGINX,
                        "ports": [{"name": "http", "container": 80}],
                        "environment": {"GREETING": "costs $5"},
                        "cpu_millis": 500,
                        "memory_mib": 256
                    },
                    "cache": {
                        "image": REDIS,
                        "command": ["redis-server", "--save", "60", "1"],
                        "mounts": [{"volume": "data", "target": "/data"}],
                        "cpu_millis": 250,
                        "memory_mib": 128
                    }
                }
            },
            "batch": {
                "services": {
                    "job": {"image": REDIS, "cpu_millis": 100, "memory_mib": 64}
                }
            }
        },
        "quotas": {
            "worker-a": {
                "max_projects": 3, "max_cpu_millis": 4000, "max_memory_mib": 2048,
                "max_volumes": 4, "max_storage_mib": 4096, "max_ports": 4,
                "ports": {"first": 20000, "last": 20099}
            },
            "worker-b": {
                "max_projects": 3, "max_cpu_millis": 4000, "max_memory_mib": 2048,
                "max_volumes": 4, "max_storage_mib": 4096, "max_ports": 4,
                "ports": {"first": 20100, "last": 20199}
            }
        }
    })
}

fn config() -> ComposeConfig {
    serde_json::from_value(config_json()).unwrap()
}

fn load(v: Value) -> Result<ComposeConfig, String> {
    serde_json::from_value::<ComposeConfig>(v).map_err(|e| e.to_string())
}

fn id(s: &str) -> CanonicalId {
    CanonicalId::parse(s).unwrap()
}

/// A full container id that differs per container name.
fn container_id(name: &str) -> String {
    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(name))
}

fn project(name: &str, path: &str, containers: &[(&str, &str)]) -> ComposeProject {
    let list: Vec<Value> = containers
        .iter()
        .map(|(n, image)| json!({"containerName": n, "containerId":container_id(n), "imageName": image, "version": ""}))
        .collect();
    serde_json::from_value(json!({
        "name": name,
        "path": path,
        "status": 0,
        "createTime":"2026-01-01 00:00:00",
        "containerSum": list.len(),
        "runContainerSum": 0,
        "configFileMissing": false,
        "containerList": list,
    }))
    .unwrap()
}

/// An in-memory stand-in for the UGOS Docker project API.
#[derive(Default)]
struct FakeNas {
    projects: Mutex<BTreeMap<String, ComposeProject>>,
    contents: Mutex<BTreeMap<String, String>>,
    taken_folders: Mutex<BTreeSet<String>>,
    calls: Mutex<Vec<String>>,
    /// Make `create` leave a half-made project behind and then fail.
    fail_create: bool,
    still_listed: bool,
    started_on_create: bool,
    /// Log pieces by container id. A log that is not here cannot be read.
    logs: Mutex<BTreeMap<String, Vec<String>>>,
    /// Image id per container id.
    images: Mutex<BTreeMap<String, String>>,
    /// Image ids present on the NAS.
    local: Mutex<BTreeSet<String>>,
    /// How the next updates go; one that is not scripted succeeds.
    updates: Mutex<VecDeque<update::Script>>,
    /// Fail listing local images from this many calls on.
    local_fails_after: Mutex<Option<usize>>,
    /// A project state that lands after so many pauses.
    later: Mutex<Option<(u32, ComposeProject)>>,
    /// Status and running count of `guard-p1` after each coming pause.
    states: Mutex<VecDeque<(i64, i64)>>,
    /// What the next create or start does once it did its work.
    after: Mutex<Option<start::After>>,
}

struct FakeLog(std::vec::IntoIter<String>);

impl super::logs::LogSource for FakeLog {
    async fn next(&mut self) -> Result<Option<String>, String> {
        Ok(self.0.next())
    }
}

impl FakeNas {
    fn call(&self, what: String) {
        self.calls.lock().unwrap().push(what);
    }

    /// Every call that changes something on the NAS, in order.
    fn mutations(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| {
                !matches!(
                    c.split(' ').next(),
                    Some("list" | "check" | "root" | "images" | "local")
                )
            })
            .cloned()
            .collect()
    }

    fn has(&self, name: &str) -> bool {
        self.projects.lock().unwrap().contains_key(name)
    }

    fn put(&self, p: ComposeProject) {
        let _ = self.projects.lock().unwrap().insert(p.name.clone(), p);
    }
}

impl ProjectApi for FakeNas {
    async fn list(&self) -> Result<Vec<ComposeProject>, String> {
        self.call("list".into());
        Ok(self.projects.lock().unwrap().values().cloned().collect())
    }

    async fn name_available(&self, name: &str) -> Result<bool, String> {
        self.call(format!("check {name}"));
        Ok(!self.has(name) && !self.taken_folders.lock().unwrap().contains(name))
    }

    async fn shared_folder(&self) -> Result<String, String> {
        self.call("root".into());
        Ok(ROOT.into())
    }

    async fn create(&self, name: &str, path: &str, content: &str) -> Result<(), String> {
        self.call(format!("create {name}"));
        let doc: Value = serde_json::from_str(content).map_err(|e| e.to_string())?;
        // UGOS lists `docker.io/library/nginx` as plain `nginx`.
        let containers: Vec<(String, String)> = doc["services"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(svc, spec)| {
                let image = image_repository(spec["image"].as_str().unwrap());
                let short = image.rsplit('/').next().unwrap().to_owned();
                (format!("{name}-{svc}-1"), short)
            })
            .collect();
        let refs: Vec<(&str, &str)> = containers
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        let mut listed = project(name, path, &refs);
        if self.started_on_create {
            listed.run_container_sum = 1;
        }
        self.put(listed);
        self.record_images(name, &doc);
        let _ = self
            .contents
            .lock()
            .unwrap()
            .insert(name.into(), content.into());
        if self.fail_create {
            return Err("compose up failed".into());
        }
        self.then(name)
    }

    async fn start(&self, name: &str) -> Result<(), String> {
        self.call(format!("start {name}"));
        if let Some(p) = self.projects.lock().unwrap().get_mut(name) {
            p.status = 1;
            p.run_container_sum = p.container_sum;
        }
        self.then(name)
    }

    async fn update(&self, name: &str, content: &str) -> Result<(), String> {
        self.call(format!("update {name}"));
        self.run_update(name, content).await
    }

    async fn container_images(&self) -> Result<BTreeMap<String, String>, String> {
        self.call("images".into());
        Ok(self.images.lock().unwrap().clone())
    }

    async fn local_images(&self) -> Result<BTreeSet<String>, String> {
        self.call("local".into());
        let calls = self.calls.lock().unwrap().clone();
        let looks = calls.iter().filter(|c| *c == "local").count();
        if self
            .local_fails_after
            .lock()
            .unwrap()
            .is_some_and(|n| looks > n)
        {
            return Err("secret detail".into());
        }
        Ok(self.local.lock().unwrap().clone())
    }

    async fn pause(&self) {
        self.tick();
    }

    async fn stop(&self, name: &str) -> Result<(), String> {
        self.call(format!("stop {name}"));
        if let Some(p) = self.projects.lock().unwrap().get_mut(name) {
            p.status = 0;
            p.run_container_sum = 0;
        }
        Ok(())
    }

    async fn remove(&self, name: &str) -> Result<(), String> {
        self.call(format!("remove {name}"));
        if self.still_listed {
            self.put(project(name, &format!("{ROOT}/{name}"), &[]));
        } else {
            let _ = self.projects.lock().unwrap().remove(name);
        }
        Ok(())
    }

    type Log = FakeLog;

    async fn open_log(&self, container_id: &str) -> Result<FakeLog, String> {
        self.call(format!("log {container_id}"));
        self.logs
            .lock()
            .unwrap()
            .get(container_id)
            .map(|pieces| FakeLog(pieces.clone().into_iter()))
            .ok_or_else(|| format!("{LOG_TEXT} is not readable"))
    }
}

/// The guard's backend, wired to the fake NAS through the real compose
/// decision code.
struct Nas {
    api: FakeNas,
    config: ComposeConfig,
    /// Whether the NAS has room right before a call is sent.
    roomy: bool,
}

impl Backend for Nas {
    async fn reserve(
        &self,
        _: &crate::request::Request,
        _: &Ownership,
    ) -> Result<Option<crate::capacity::Reservation>, Refusal> {
        Ok(None)
    }

    async fn exists(&self, resource: &ResourceRef) -> Result<bool, Refusal> {
        exists_with(&self.api, &self.config, &resource.id).await
    }

    async fn execute(&self, ctx: Context<'_>) -> Result<Done, Refusal> {
        let ctx = Context {
            headroom: self.roomy.then_some(&crate::backend::Roomy as _),
            ..ctx
        };
        execute_with(&self.api, &self.config, ctx).await
    }
}

fn principal(name: &str, roles: &[Role]) -> Principal {
    Principal {
        id: id(name),
        roles: roles.iter().copied().collect(),
    }
}

/// The NAS holds every approved image unless the test already loaded some.
fn executor_with(api: FakeNas, config: ComposeConfig, audit: AuditLog) -> Executor<Nas> {
    if api.local.lock().unwrap().is_empty() {
        *api.local.lock().unwrap() = config.image_ids.values().cloned().collect();
    }
    let mut identities = IdentityMap::default();
    for (key, p) in [
        ("key-a", principal("worker-a", &[Role::DevOperator])),
        ("key-b", principal("worker-b", &[Role::DevOperator])),
        ("key-c", principal("worker-c", &[Role::DevOperator])),
    ] {
        let _ = identities.principals.insert(key.into(), p);
    }
    Executor {
        identities,
        policy: Policy::default(),
        ownership: Ownership::default(),
        ownership_file: None,
        audit,
        backend: Nas {
            api,
            config,
            roomy: true,
        },
        grants: NoGrants,
        now: || 1_700_000_000,
    }
}

fn executor() -> Executor<Nas> {
    executor_with(FakeNas::default(), config(), AuditLog::in_memory())
}

fn block<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(f)
}

fn send(ex: &mut Executor<Nas>, key: &str, rid: &str, project: &str, op: Value) -> Outcome {
    let body = json!({
        "schema": 1,
        "request_id": rid,
        "resource": {"kind": "compose_project", "id": project},
        "op": op,
    })
    .to_string();
    block(ex.handle(&TransportIdentity(key.into()), &body)).outcome
}

fn create(ex: &mut Executor<Nas>, key: &str, rid: &str, project: &str, port: u16) -> Outcome {
    send(
        ex,
        key,
        rid,
        project,
        json!({"action": "compose.create", "params": {"template": "web-cache", "ports": {"http": port}}}),
    )
}

fn code(outcome: &Outcome) -> Option<RefusalCode> {
    match outcome {
        Outcome::Refused { refusal } | Outcome::Failed { refusal } => Some(refusal.code),
        Outcome::Ok { .. } => None,
    }
}

fn result(outcome: Outcome) -> Value {
    match outcome {
        Outcome::Ok { result } => result,
        other => panic!("expected success, got {other:?}"),
    }
}

fn simple(action: &str) -> Value {
    json!({ "action": action })
}

// ── Configuration and rendering ─────────────────────────────────────

#[test]
fn fixture_config_loads_and_renders_only_guard_keys() {
    let config = config();
    let template = &config.templates[&id("web-cache")];
    let names = names(
        "guard-p1",
        &id("worker-a"),
        &id("web-cache"),
        template,
        &id("r1"),
    );
    let ports = BTreeMap::from([("http".to_owned(), 20_001)]);
    let text = render(template, &names, &ports);
    let doc: Value = serde_json::from_str(&text).unwrap();

    assert_eq!(doc["name"], "guard-p1");
    for svc in doc["services"].as_object().unwrap().values() {
        for key in svc.as_object().unwrap().keys() {
            assert!(SERVICE_KEYS.contains(&key.as_str()), "unexpected key {key}");
        }
        assert_eq!(svc["networks"], json!([NETWORK_KEY]));
        assert_eq!(svc["security_opt"], json!(["no-new-privileges:true"]));
        assert_eq!(svc["restart"], "no");
        assert_eq!(
            svc["logging"],
            json!({"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}})
        );
    }
    for word in [
        "privileged",
        "cap_add",
        "devices",
        "network_mode",
        "\"pid\"",
        "\"ipc\"",
        "sysctls",
        "external",
        "\"bind\"",
        "docker.sock",
    ] {
        assert!(!text.contains(word), "{word} in rendered file");
    }
    let web = &doc["services"]["web"];
    assert_eq!(
        web["ports"],
        json!([{"target": 80, "published": "20001", "protocol": "tcp"}])
    );
    assert_eq!(web["cpus"], "0.500");
    assert_eq!(web["mem_limit"], "256m");
    assert_eq!(web["environment"]["GREETING"], "costs $$5");
    let cache = &doc["services"]["cache"];
    assert_eq!(cache["volumes"][0]["type"], "volume");
    assert_eq!(cache["volumes"][0]["source"], "data");
    let net = &doc["networks"][NETWORK_KEY];
    assert_eq!(
        net["name"],
        super::network_name("guard-p1", &id("worker-a"))
    );
    assert_eq!(net["internal"], false);
    assert_eq!(
        doc["volumes"]["data"]["name"],
        volume_name("guard-p1", "data", &id("r1"))
    );
    assert!(doc["volumes"]["data"].get("external").is_none());
}

#[test]
fn networks_are_distinct_even_with_ambiguous_separators() {
    assert_ne!(
        super::network_name("a_b", &id("c")),
        super::network_name("a", &id("b_c"))
    );
}

#[test]
fn volume_names_never_repeat_across_creations() {
    let a = volume_name("guard-p1", "data", &id("r1"));
    let b = volume_name("guard-p1", "data", &id("r2"));
    assert_ne!(a, b);
    assert!(a.starts_with("guard-p1_data_"));
}

#[test]
fn image_repository_strips_tag_and_digest_but_keeps_registry_port() {
    assert_eq!(image_repository(NGINX), "docker.io/library/nginx");
    assert_eq!(
        image_repository("registry.local:5000/team/app:1.2@sha256:00"),
        "registry.local:5000/team/app"
    );
    assert_eq!(
        image_repository("registry.local:5000/app@sha256:00"),
        "registry.local:5000/app"
    );
}

/// Merge `patch` into the `web` service of the fixture and load it.
fn with_web(patch: &Value) -> Result<ComposeConfig, String> {
    let mut v = config_json();
    let web = v["templates"]["web-cache"]["services"]["web"]
        .as_object_mut()
        .unwrap();
    for (k, val) in patch.as_object().unwrap() {
        let _ = web.insert(k.clone(), val.clone());
    }
    load(v)
}

#[test]
fn forbidden_service_settings_fail_to_load() {
    for patch in [
        json!({"privileged": true}),
        json!({"cap_add": ["NET_ADMIN"]}),
        json!({"devices": ["/dev/sda:/dev/sda"]}),
        json!({"network_mode": "host"}),
        json!({"pid": "host"}),
        json!({"ipc": "host"}),
        json!({"security_opt": ["seccomp=unconfined"]}),
        json!({"sysctls": {"net.ipv4.ip_forward": "1"}}),
        json!({"volumes": ["/:/host"]}),
        json!({"networks": ["someone-elses"]}),
        json!({"userns_mode": "host"}),
        json!({"user": "root"}),
        json!({"image": "docker.io/library/nginx:latest"}),
        json!({"image": "docker.io/library/nginx@sha256:short"}),
        json!({"image": "docker.io/library/other:1@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}),
        json!({"environment": {"SOCK": "unix:///var/run/docker.sock"}}),
        json!({"environment": {"DOCKER_HOST": "tcp://127.0.0.1:2375"}}),
        json!({"command": ["sh", "-c", "curl --unix-socket /run/Docker.Sock x"]}),
        json!({"command": ["line\nbreak"]}),
        json!({"cpu_millis": 0}),
        json!({"memory_mib": 1}),
        json!({"pids_limit": 0}),
        json!({"mounts": [{"volume": "/etc", "target": "/etc"}]}),
        json!({"mounts": [{"volume": "../data", "target": "/data"}]}),
        json!({"mounts": [{"volume": "not-declared", "target": "/data"}]}),
        json!({"mounts": [{"volume": "data", "target": "/var/run/docker.sock"}]}),
        json!({"mounts": [{"volume": "data", "target": "relative/path"}]}),
        json!({"mounts": [{"volume": "data", "target": "/a/../b"}]}),
        json!({"mounts": [{"volume": "data", "target": "/"}]}),
        json!({"mounts": [{"volume": "data", "target": "/proc/sys"}]}),
        json!({"mounts": [{"volume": "data", "target": "/data", "type": "bind"}]}),
        json!({"mounts": [{"volume": "data", "target": "/data", "source": "/srv"}]}),
        json!({"ports": [{"name": "http", "container": 80, "host": 80}]}),
        json!({"ports": [{"name": "http", "container": 0}]}),
        json!({"ports": [{"name": "http", "container": 80}, {"name": "http", "container": 81}]}),
    ] {
        assert!(with_web(&patch).is_err(), "accepted {patch}");
    }
}

type Mutation = Box<dyn Fn(&mut Value)>;

#[test]
fn forbidden_template_and_quota_settings_fail_to_load() {
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "external volume",
            Box::new(|v| v["templates"]["web-cache"]["volumes"]["data"]["external"] = json!(true)),
        ),
        (
            "foreign volume name",
            Box::new(|v| {
                v["templates"]["web-cache"]["volumes"]["data"]["name"] = json!("someone_data");
            }),
        ),
        (
            "template network",
            Box::new(|v| {
                v["templates"]["web-cache"]["networks"] = json!({"outside": {"external": true}});
            }),
        ),
        (
            "ports on an internal network",
            Box::new(|v| v["templates"]["web-cache"]["internal_network"] = json!(true)),
        ),
        (
            "unpinned allowlist entry",
            Box::new(|v| v["images"] = json!([NGINX, REDIS, "busybox:latest"])),
        ),
        (
            "port range below 1024",
            Box::new(|v| v["quotas"]["worker-a"]["ports"] = json!({"first": 80, "last": 2000})),
        ),
        (
            "backwards port range",
            Box::new(|v| {
                v["quotas"]["worker-a"]["ports"] = json!({"first": 21000, "last": 20000});
            }),
        ),
        (
            "overlapping port ranges",
            Box::new(|v| {
                v["quotas"]["worker-b"]["ports"] = json!({"first": 20050, "last": 20150});
            }),
        ),
        (
            "host path with `..` as project root",
            Box::new(|v| v["project_root"] = json!("/volume1/../etc")),
        ),
        (
            "relative project root",
            Box::new(|v| v["project_root"] = json!("docker")),
        ),
        (
            "unknown top-level field",
            Box::new(|v| v["compose_yaml"] = json!("services: {}")),
        ),
        (
            "uppercase prefix",
            Box::new(|v| v["project_prefix"] = json!("Guard-")),
        ),
        (
            "template without services",
            Box::new(|v| v["templates"]["empty"] = json!({"services": {}})),
        ),
    ];
    for (what, mutate) in &cases {
        let mut v = config_json();
        mutate(&mut v);
        assert!(load(v).is_err(), "accepted {what}");
    }
    assert!(load(config_json()).is_ok());
}

#[test]
fn port_ranges_compare_inclusively() {
    let a = PortRange {
        first: 20000,
        last: 20099,
    };
    assert!(a.contains(20000) && a.contains(20099) && !a.contains(20100));
    assert!(a.overlaps(PortRange {
        first: 20099,
        last: 20100
    }));
    assert!(!a.overlaps(PortRange {
        first: 20100,
        last: 20199
    }));
}

#[test]
fn project_names_refuse_ids_compose_would_fold() {
    let config = config();
    assert_eq!(project_name(&config, &id("dev-1")).unwrap(), "guard-dev-1");
    for bad in ["Dev-1", "dev.1"] {
        assert_eq!(
            project_name(&config, &id(bad)).unwrap_err().code,
            RefusalCode::InvalidRequest
        );
    }
    let long = "a".repeat(60);
    assert!(project_name(&config, &id(&long)).is_err());
}

// ── Identity ────────────────────────────────────────────────────────

#[test]
fn identity_check_against_a_listed_project_fixture() {
    let config = config();
    let template = &config.templates[&id("web-cache")];
    // The per-project shape of GetProjectListV3, as documented.
    let listed: ComposeProject = serde_json::from_value(json!({
        "name": "guard-p1",
        "path": "/volume1/docker/guard-p1",
        "status": 1,
        "containerSum": 2,
        "runContainerSum": 2,
        "configFileMissing": false,
        "createTime": "2026-01-01 00:00:00",
        "containerList": [
            {"containerName": "guard-p1-web-1", "containerId": "c1", "imageName": "nginx", "version": "1.27", "restartPolicy": "no"},
            {"containerName": "guard-p1-cache-1", "containerId": "c2", "imageName": "redis", "version": "7", "restartPolicy": "no"}
        ],
        "quickAccess": null,
        "application": "",
        "containerNum": 2,
        "progress": 100,
        "imgHasUpdate": false
    }))
    .unwrap();
    let expected = Expected {
        name: "guard-p1",
        path: "/volume1/docker/guard-p1",
        template: Some(template),
    };
    verify_identity(&listed, &expected).unwrap();

    let moved = Expected {
        path: "/volume1/docker/elsewhere",
        ..expected
    };
    assert_eq!(
        verify_identity(&listed, &moved).unwrap_err().code,
        RefusalCode::Conflict
    );

    let mut extra = listed.clone();
    let mut shell = extra.container_list.as_ref().unwrap()[0].clone();
    shell.container_name = "guard-p1-shell-1".into();
    extra.container_list.as_mut().unwrap().push(shell);
    assert!(verify_identity(&extra, &expected).is_err());

    let mut swapped = listed.clone();
    swapped.container_list.as_mut().unwrap()[0].image_name = "attacker/nginx-ish".into();
    assert!(verify_identity(&swapped, &expected).is_err());

    let mut incomplete = listed.clone();
    incomplete.container_list = None;
    assert!(verify_identity(&incomplete, &expected).is_err());
    let mut unverified = listed.clone();
    unverified.container_list.as_mut().unwrap()[0].image_name = String::new();
    assert!(verify_identity(&unverified, &expected).is_err());
    let mut missing = listed;
    missing.config_file_missing = true;
    assert!(verify_identity(&missing, &expected).is_err());
}

// ── Lifecycle through the executor ──────────────────────────────────

#[test]
fn owned_project_lifecycle() {
    let mut ex = executor();
    let out = result(create(&mut ex, "key-a", "r1", "p1", 20_001));
    assert_eq!(out["project"], "guard-p1");
    assert_eq!(out["path"], "/volume1/docker/guard-p1");
    assert_eq!(out["ports"]["http"], 20_001);
    let rec = ex
        .ownership
        .get(&ResourceRef::new(ResourceKind::ComposeProject, id("p1")))
        .unwrap()
        .clone();
    assert_eq!(rec.owner.as_str(), "worker-a");
    assert_eq!(super::Binding::read(&rec).unwrap().name, "guard-p1");
    assert_eq!(
        rec.template.as_ref().map(CanonicalId::as_str),
        Some("web-cache")
    );

    // The file UGOS was given is the guard's own rendering, not anything
    // from the request.
    let content = ex.backend.api.contents.lock().unwrap()["guard-p1"].clone();
    let doc: Value = serde_json::from_str(&content).unwrap();
    assert_eq!(
        doc["networks"][NETWORK_KEY]["name"],
        super::network_name("guard-p1", &id("worker-a"))
    );

    let status = result(send(&mut ex, "key-a", "r2", "p1", simple("compose.status")));
    assert_eq!(status["project"], "guard-p1");
    assert_eq!(status["containers"], 2);
    for (rid, action) in [
        ("r3", "compose.start"),
        ("r4", "compose.stop"),
        ("r5", "compose.start"),
    ] {
        let _ = result(send(&mut ex, "key-a", rid, "p1", simple(action)));
    }
    let removed = result(send(&mut ex, "key-a", "r6", "p1", simple("compose.remove")));
    assert_eq!(
        removed["volumes_left"],
        json!([volume_name("guard-p1", "data", &id("r1"))])
    );
    assert!(ex.ownership.managed.is_empty());
    assert!(!ex.backend.api.has("guard-p1"));
    assert_eq!(
        ex.backend.api.mutations(),
        [
            "create guard-p1",
            "start guard-p1",
            "stop guard-p1",
            "start guard-p1",
            "remove guard-p1"
        ]
    );
    assert_eq!(ex.audit.unfinished().len(), 0);
    crate::audit::verify_chain(ex.audit.receipts()).unwrap();
}

#[test]
fn workers_cannot_touch_each_others_projects_in_either_direction() {
    let mut ex = executor();
    let _ = result(create(&mut ex, "key-a", "a1", "pa", 20_001));
    let _ = result(create(&mut ex, "key-b", "b1", "pb", 20_101));
    let before = ex.backend.api.mutations();

    let mut n = 0;
    for (key, target) in [("key-b", "pa"), ("key-a", "pb")] {
        for action in [
            "compose.status",
            "compose.start",
            "compose.stop",
            "compose.restart",
            "compose.remove",
        ] {
            n += 1;
            let out = send(&mut ex, key, &format!("x{n}"), target, simple(action));
            assert_eq!(
                code(&out),
                Some(RefusalCode::ForeignResource),
                "{key} {action} {target}"
            );
        }
        // Creating over the other's id is refused too.
        n += 1;
        let out = create(&mut ex, key, &format!("x{n}"), target, 20_050);
        assert_eq!(code(&out), Some(RefusalCode::AlreadyExists));
    }
    assert_eq!(ex.backend.api.mutations(), before);
    assert_eq!(ex.ownership.managed.len(), 2);

    // Each worker's network carries its own name; they never share one.
    let contents = ex.backend.api.contents.lock().unwrap().clone();
    let net = |p: &str| -> Value {
        serde_json::from_str::<Value>(&contents[p]).unwrap()["networks"][NETWORK_KEY]["name"]
            .clone()
    };
    assert_ne!(net("guard-pa"), net("guard-pb"));
}

#[test]
fn ports_outside_the_principals_range_are_refused() {
    let mut ex = executor();
    // 20150 lies in worker-b's range.
    for (rid, port) in [("r1", 80), ("r2", 1023), ("r3", 20_150), ("r4", 30_000)] {
        let out = create(&mut ex, "key-a", rid, "p1", port);
        assert_eq!(
            code(&out),
            Some(RefusalCode::ForbiddenParameter),
            "port {port}"
        );
    }
    let missing = send(
        &mut ex,
        "key-a",
        "r5",
        "p1",
        json!({"action": "compose.create", "params": {"template": "web-cache"}}),
    );
    assert_eq!(code(&missing), Some(RefusalCode::InvalidRequest));
    let unknown = send(
        &mut ex,
        "key-a",
        "r6",
        "p1",
        json!({"action": "compose.create", "params": {"template": "web-cache", "ports": {"http": 20001, "admin": 20002}}}),
    );
    assert_eq!(code(&unknown), Some(RefusalCode::InvalidRequest));
    assert_eq!(ex.backend.api.mutations(), [] as [&str; 0]);
    assert!(ex.ownership.managed.is_empty());
}

#[test]
fn requests_cannot_carry_compose_settings() {
    let mut ex = executor();
    for (rid, params) in [
        ("r1", json!({"template": "web-cache", "privileged": true})),
        (
            "r2",
            json!({"template": "web-cache", "compose": "services: {}"}),
        ),
        ("r3", json!({"template": "web-cache", "image": NGINX})),
        (
            "r4",
            json!({"template": "web-cache", "volumes": ["/:/host"]}),
        ),
        (
            "r5",
            json!({"template": "web-cache", "network_mode": "host"}),
        ),
        ("r6", json!({"template": "../web-cache"})),
    ] {
        let out = send(
            &mut ex,
            "key-a",
            rid,
            "p1",
            json!({"action": "compose.create", "params": params}),
        );
        assert_eq!(code(&out), Some(RefusalCode::InvalidRequest), "{params}");
    }
    let unapproved = send(
        &mut ex,
        "key-a",
        "r7",
        "p1",
        json!({"action": "compose.create", "params": {"template": "shell-anything"}}),
    );
    assert_eq!(code(&unapproved), Some(RefusalCode::ForbiddenParameter));
    // A principal with no quota creates nothing.
    let no_quota = send(
        &mut ex,
        "key-c",
        "r8",
        "p1",
        json!({"action": "compose.create", "params": {"template": "batch"}}),
    );
    assert_eq!(code(&no_quota), Some(RefusalCode::QuotaExceeded));
    assert_eq!(ex.backend.api.mutations(), [] as [&str; 0]);
}

/// The test configuration plus a template `stack` of `n` small services.
fn stack_json(n: usize, max_services: Option<u64>) -> Value {
    let services: serde_json::Map<String, Value> = (0..n)
        .map(|i| {
            let spec = json!({"image": NGINX, "cpu_millis": 10, "memory_mib": 16});
            (format!("s{i:02}"), spec)
        })
        .collect();
    let mut v = config_json();
    v["templates"]["stack"] = json!({"services": services});
    if let Some(max) = max_services {
        v["max_services"] = json!(max);
    }
    v
}

#[test]
fn the_service_limit_is_configurable_and_bounded() {
    // Left out, the limit stays what it always was.
    assert_eq!(config().max_services, 16);
    assert_eq!(ComposeConfig::default().max_services, 16);
    assert!(load(stack_json(16, None)).is_ok());
    let err = load(stack_json(17, None)).unwrap_err();
    assert!(
        err.contains("template stack") && err.contains("17"),
        "{err}"
    );

    assert!(load(stack_json(33, Some(33))).is_ok());
    assert!(load(stack_json(34, Some(33))).is_err());
    assert!(load(stack_json(64, Some(64))).is_ok());
    for bad in [json!(0), json!(65), json!(-1), json!("33"), json!(null)] {
        let mut v = config_json();
        v["max_services"] = bad.clone();
        assert!(load(v).is_err(), "{bad}");
    }

    // A configuration built in code is held to the same limit.
    let mut built = load(stack_json(33, Some(33))).unwrap();
    built.max_services = 32;
    assert!(built.validate().is_err());
}

#[test]
fn a_33_service_project_runs_its_lifecycle_within_quota() {
    // 33 services at 10 millis and 16 MiB each: 330 millis, 528 MiB.
    let mut v = stack_json(33, Some(33));
    v["quotas"]["worker-a"]["max_memory_mib"] = json!(1055);
    let mut ex = executor_with(FakeNas::default(), load(v).unwrap(), AuditLog::in_memory());
    let stack = json!({"action": "compose.create", "params": {"template": "stack"}});

    let _ = result(send(&mut ex, "key-a", "r1", "p1", stack.clone()));
    let written: Value = {
        let contents = ex.backend.api.contents.lock().unwrap();
        serde_json::from_str(contents.values().next().unwrap()).unwrap()
    };
    assert_eq!(written["services"].as_object().unwrap().len(), 33);
    for (i, action) in ["start", "status", "stop", "start"].iter().enumerate() {
        let op = simple(&format!("compose.{action}"));
        let _ = result(send(&mut ex, "key-a", &format!("op{i}"), "p1", op));
    }

    // The raised limit buys no resources: a second one is 1 MiB too much.
    let before = ex.backend.api.mutations();
    let out = send(&mut ex, "key-a", "r2", "p2", stack.clone());
    assert_eq!(code(&out), Some(RefusalCode::QuotaExceeded));
    // Nor does it open the project to another worker.
    let foreign = send(&mut ex, "key-b", "r3", "p1", simple("compose.stop"));
    assert_eq!(code(&foreign), Some(RefusalCode::ForeignResource));
    assert_eq!(ex.backend.api.mutations(), before);

    let _ = result(send(&mut ex, "key-a", "r4", "p1", simple("compose.remove")));
    let _ = result(send(&mut ex, "key-a", "r5", "p2", stack));
}

#[test]
fn quotas_are_enforced_per_principal() {
    let mut v = config_json();
    v["quotas"]["worker-a"]["max_projects"] = json!(2);
    v["quotas"]["worker-a"]["max_memory_mib"] = json!(500);
    let mut ex = executor_with(FakeNas::default(), load(v).unwrap(), AuditLog::in_memory());

    // web-cache needs 384 MiB: one fits, a second passes the memory quota.
    let _ = result(create(&mut ex, "key-a", "r1", "p1", 20_001));
    let out = create(&mut ex, "key-a", "r2", "p2", 20_002);
    assert_eq!(code(&out), Some(RefusalCode::QuotaExceeded));
    // batch needs 64 MiB and still fits; a third project passes the count.
    let batch = json!({"action": "compose.create", "params": {"template": "batch"}});
    let _ = result(send(&mut ex, "key-a", "r3", "p3", batch.clone()));
    let out = send(&mut ex, "key-a", "r4", "p4", batch.clone());
    assert_eq!(code(&out), Some(RefusalCode::QuotaExceeded));
    // Worker B's quota is its own.
    let _ = result(send(&mut ex, "key-b", "r5", "p5", batch.clone()));
    // Removing frees the quota again.
    let _ = result(send(&mut ex, "key-a", "r6", "p3", simple("compose.remove")));
    let _ = result(send(&mut ex, "key-a", "r7", "p4", batch));
}

#[test]
fn a_project_gone_or_replaced_meanwhile_is_a_conflict() {
    let mut ex = executor();
    let _ = result(create(&mut ex, "key-a", "r1", "p1", 20_001));
    let _ = result(create(&mut ex, "key-a", "r2", "p2", 20_002));
    let _ = result(create(&mut ex, "key-a", "r3", "p3", 20_003));
    let before = ex.backend.api.mutations();

    // Deleted behind the guard's back.
    let _ = ex.backend.api.projects.lock().unwrap().remove("guard-p1");
    // Replaced by something else under the same name, in another folder.
    ex.backend.api.put(project(
        "guard-p2",
        "/volume1/elsewhere/guard-p2",
        &[("guard-p2-web-1", "nginx")],
    ));
    // Replaced in place by a project with a service the template lacks.
    ex.backend.api.put(project(
        "guard-p3",
        "/volume1/docker/guard-p3",
        &[("guard-p3-shell-1", "alpine")],
    ));

    let mut n = 0;
    for target in ["p1", "p2", "p3"] {
        for action in ["compose.start", "compose.status", "compose.remove"] {
            n += 1;
            let out = send(&mut ex, "key-a", &format!("x{n}"), target, simple(action));
            assert_eq!(code(&out), Some(RefusalCode::Conflict), "{target} {action}");
        }
    }
    assert_eq!(ex.backend.api.mutations(), before);
    // Nothing is forgotten on a conflict; the operator reconciles.
    assert_eq!(ex.ownership.managed.len(), 3);
}

#[test]
fn replayed_request_is_refused_without_touching_the_nas() {
    let mut ex = executor();
    let _ = result(create(&mut ex, "key-a", "r1", "p1", 20_001));
    let _ = result(send(&mut ex, "key-a", "r2", "p1", simple("compose.stop")));
    let before = ex.backend.api.mutations();
    let out = send(&mut ex, "key-a", "r2", "p1", simple("compose.stop"));
    assert_eq!(code(&out), Some(RefusalCode::Replay));
    let out = create(&mut ex, "key-a", "r1", "p9", 20_009);
    assert_eq!(code(&out), Some(RefusalCode::Replay));
    assert_eq!(ex.backend.api.mutations(), before);
}

#[test]
fn crash_between_intent_and_outcome_is_unfinished_and_never_adopted() {
    let dir = std::env::temp_dir().join(format!("ugos-guard-compose-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.jsonl");
    {
        // The guard wrote its intent, UGOS made the project, then the guard
        // died before writing the outcome or the ownership record.
        let mut audit = AuditLog::open(&log).unwrap();
        let _ = audit
            .append(Entry {
                at: 1,
                request_id: "r-crash".into(),
                principal: "worker-a".into(),
                action: "compose.create".into(),
                resource: "compose_project:p1".into(),
                phase: Phase::Intent,
                ok: true,
                cleanup_volumes: Vec::new(),
                log_read: None,
                refusal: None,
                grant: None,
            })
            .unwrap();
    }
    let nas = FakeNas::default();
    nas.put(project(
        "guard-p1",
        "/volume1/docker/guard-p1",
        &[("guard-p1-web-1", "nginx")],
    ));
    let audit = AuditLog::open(&log).unwrap();
    assert_eq!(audit.unfinished().len(), 1);
    let mut ex = executor_with(nas, config(), audit);

    // Re-running the interrupted request is a replay.
    let out = create(&mut ex, "key-a", "r-crash", "p1", 20_001);
    assert_eq!(code(&out), Some(RefusalCode::Replay));
    // A fresh request for the same id does not adopt the orphan.
    let out = create(&mut ex, "key-a", "r-again", "p1", 20_001);
    assert_eq!(code(&out), Some(RefusalCode::AlreadyExists));
    // Nor can anyone act on it: it is not managed.
    let out = send(&mut ex, "key-a", "r-stop", "p1", simple("compose.stop"));
    assert_eq!(code(&out), Some(RefusalCode::Unmanaged));
    assert!(ex.ownership.managed.is_empty());
    assert_eq!(ex.backend.api.mutations(), [] as [&str; 0]);
    // Still listed as unfinished after the later requests, for the operator.
    assert_eq!(ex.audit.unfinished().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pending_create_allows_portless_work_but_blocks_reassigned_ports() {
    let mut ex = executor();
    ex.backend.api.fail_create = true;
    assert_eq!(
        code(&create(&mut ex, "key-a", "failed", "p1", 20_001)),
        Some(RefusalCode::BackendError)
    );
    ex.backend.api.fail_create = false;
    let _ = result(send(
        &mut ex,
        "key-b",
        "batch",
        "p2",
        json!({"action":"compose.create","params":{"template":"batch"}}),
    ));
    let mut updated = config_json();
    updated["quotas"]["worker-a"]["ports"] = json!({"first":20200,"last":20299});
    updated["quotas"]["worker-b"]["ports"] = json!({"first":20000,"last":20099});
    ex.backend.config = load(updated).unwrap();
    let out = create(&mut ex, "key-b", "reassigned", "p3", 20_001);
    assert_eq!(code(&out), Some(RefusalCode::Conflict));
    let same_owner = create(&mut ex, "key-a", "more", "p4", 20_201);
    assert_eq!(code(&same_owner), Some(RefusalCode::QuotaExceeded));
    assert_eq!(
        ex.backend.api.mutations(),
        ["create guard-p1", "create guard-p2"]
    );
    assert_eq!(ex.ownership.managed.len(), 2);
    assert!(
        ex.ownership
            .get(&ResourceRef::new(ResourceKind::ComposeProject, id("p1")))
            .unwrap()
            .backend_id
            .is_none()
    );
}

#[test]
fn removal_manifest_survives_a_lost_response_or_inconclusive_listing() {
    for retained in [false, true] {
        let mut ex = executor();
        let dir =
            std::env::temp_dir().join(format!("compose-receipt-{}-{retained}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        ex.audit = AuditLog::open(&path).unwrap();
        ex.backend.api.still_listed = retained;
        let _ = result(create(&mut ex, "key-a", "original", "p1", 20_001));
        let _ = send(&mut ex, "key-a", "remove", "p1", simple("compose.remove"));
        assert_eq!(ex.ownership.managed.is_empty(), !retained);
        drop(ex);
        let log = AuditLog::open(&path).unwrap();
        let intent = log
            .receipts()
            .iter()
            .find(|r| r.entry.phase == Phase::Intent && r.entry.request_id == "remove")
            .unwrap();
        assert_eq!(
            intent.entry.cleanup_volumes,
            [volume_name("guard-p1", "data", &id("original"))]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn failed_intent_never_leaves_a_phantom_project() {
    let mut ex = executor();
    let dir = std::env::temp_dir().join(format!("compose-intent-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("audit.jsonl");
    ex.audit = AuditLog::open(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    ex.ownership_file = Some(crate::ownership::OwnershipFile::new(
        dir.join("ledger.json"),
    ));
    let out = create(&mut ex, "key-a", "failed", "p1", 20_001);
    assert!(matches!(out, Outcome::Refused { .. }));
    assert!(ex.ownership.managed.is_empty());
    assert_eq!(
        ex.ownership_file.as_ref().unwrap().load().unwrap(),
        ex.ownership
    );
    assert_eq!(ex.backend.api.mutations(), [] as [&str; 0]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unexpected_start_and_incomplete_removal_keep_custody() {
    let mut ex = executor();
    ex.backend.api.started_on_create = true;
    assert_eq!(
        code(&create(&mut ex, "key-a", "r1", "p1", 20_001)),
        Some(RefusalCode::Conflict)
    );
    assert!(
        ex.ownership
            .managed
            .values()
            .next()
            .unwrap()
            .backend_id
            .is_none()
    );
    assert_eq!(ex.backend.api.mutations(), ["create guard-p1"]);

    let mut ex = executor();
    ex.backend.api.still_listed = true;
    let _ = result(create(&mut ex, "key-a", "r1", "p1", 20_001));
    let removed = send(&mut ex, "key-a", "r2", "p1", simple("compose.remove"));
    assert_eq!(code(&removed), Some(RefusalCode::Conflict));
    assert_eq!(ex.ownership.managed.len(), 1);
}

#[test]
fn ambiguous_create_keeps_custody_and_never_deletes_by_name() {
    let nas = FakeNas {
        fail_create: true,
        ..FakeNas::default()
    };
    let mut ex = executor_with(nas, config(), AuditLog::in_memory());
    let dir = std::env::temp_dir().join(format!("compose-pending-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = crate::ownership::OwnershipFile::new(dir.join("ledger.json"));
    ex.ownership_file = Some(file);
    let out = create(&mut ex, "key-a", "r1", "p1", 20_001);
    let Outcome::Failed { refusal } = &out else {
        panic!("expected failure, got {out:?}");
    };
    assert_eq!(refusal.code, RefusalCode::BackendError);
    assert!(!refusal.message.contains("compose up failed"));
    let ledger = ex.ownership_file.as_ref().unwrap().load().unwrap();
    assert_eq!(ledger, ex.ownership);
    assert!(ledger.managed.values().next().unwrap().backend_id.is_none());
    ex.ownership = ledger;
    for (i, action) in [
        "compose.start",
        "compose.stop",
        "compose.status",
        "compose.restart",
        "compose.remove",
    ]
    .iter()
    .enumerate()
    {
        let out = send(&mut ex, "key-a", &format!("q{i}"), "p1", simple(action));
        assert_eq!(code(&out), Some(RefusalCode::Conflict));
    }
    assert_eq!(
        code(&create(&mut ex, "key-a", "retry", "p1", 20_001)),
        Some(RefusalCode::AlreadyExists)
    );
    assert!(ex.backend.api.has("guard-p1"));
    assert_eq!(ex.backend.api.mutations(), ["create guard-p1"]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn replacement_with_identical_services_or_a_changed_template_is_refused() {
    let mut ex = executor();
    let _ = result(create(&mut ex, "key-a", "r1", "p1", 20_001));
    assert_eq!(
        code(&create(&mut ex, "key-a", "r2", "p2", 20_001)),
        Some(RefusalCode::Conflict)
    );
    let mut project = ex.backend.api.projects.lock().unwrap()["guard-p1"].clone();
    let original = project.clone();
    project.container_list.as_mut().unwrap()[0].container_id = "new-container".into();
    ex.backend.api.put(project);
    assert_eq!(
        code(&send(
            &mut ex,
            "key-a",
            "r3",
            "p1",
            simple("compose.remove")
        )),
        Some(RefusalCode::Conflict)
    );
    ex.backend.api.put(original);
    ex.backend
        .config
        .templates
        .get_mut(&id("web-cache"))
        .unwrap()
        .services
        .get_mut("web")
        .unwrap()
        .cpu_millis = 1;
    assert_eq!(
        code(&send(&mut ex, "key-a", "r4", "p1", simple("compose.start"))),
        Some(RefusalCode::Conflict)
    );
    assert_eq!(
        code(&create(&mut ex, "key-a", "r5", "p3", 20_003)),
        Some(RefusalCode::QuotaExceeded)
    );
    assert_eq!(ex.backend.api.mutations(), ["create guard-p1"]);
}

#[test]
fn existing_unmanaged_projects_and_taken_folders_block_create() {
    let nas = FakeNas::default();
    nas.put(project("guard-p1", "/volume1/docker/guard-p1", &[]));
    let _ = nas.taken_folders.lock().unwrap().insert("guard-p2".into());
    let mut ex = executor_with(nas, config(), AuditLog::in_memory());
    for (rid, p) in [("r1", "p1"), ("r2", "p2")] {
        let out = create(&mut ex, "key-a", rid, p, 20_001);
        assert_eq!(code(&out), Some(RefusalCode::AlreadyExists), "{p}");
    }
    let out = create(&mut ex, "key-a", "r3", "Upper", 20_001);
    assert_eq!(code(&out), Some(RefusalCode::InvalidRequest));
    assert_eq!(ex.backend.api.mutations(), [] as [&str; 0]);
}

#[test]
fn disabled_compose_does_nothing() {
    let mut v = config_json();
    v["enabled"] = json!(false);
    let mut ex = executor_with(FakeNas::default(), load(v).unwrap(), AuditLog::in_memory());
    let out = create(&mut ex, "key-a", "r1", "p1", 20_001);
    assert!(code(&out).is_some());
    assert_eq!(ex.backend.api.mutations(), [] as [&str; 0]);
    assert!(ex.ownership.managed.is_empty());
    assert!(!ComposeConfig::default().enabled);
}

#[test]
fn withdrawing_the_template_requires_operator_reconciliation() {
    let mut ex = executor();
    let _ = result(create(&mut ex, "key-a", "r1", "p1", 20_001));
    let _ = ex.backend.config.templates.remove(&id("web-cache"));
    // The quota cannot count it any more, so nothing new may be created...
    let out = send(
        &mut ex,
        "key-a",
        "r2",
        "p2",
        json!({"action": "compose.create", "params": {"template": "batch"}}),
    );
    assert_eq!(code(&out), Some(RefusalCode::QuotaExceeded));
    let out = send(&mut ex, "key-a", "r3", "p1", simple("compose.remove"));
    assert_eq!(code(&out), Some(RefusalCode::Conflict));
    assert_eq!(ex.backend.api.mutations(), ["create guard-p1"]);
    assert_eq!(ex.ownership.managed.len(), 1);
}

// ── Logs ────────────────────────────────────────────────────────────

/// Stands for anything an application may print.
const LOG_TEXT: &str = "app-said-this";

fn logs(service: &str) -> Value {
    json!({"action": "compose.logs", "params": {"service": service}})
}

/// Projects `pa` of worker A and `pb` of worker B, each service with a log.
fn executor_with_logs() -> Executor<Nas> {
    let mut ex = executor();
    let _ = result(create(&mut ex, "key-a", "a1", "pa", 20_001));
    let _ = result(create(&mut ex, "key-b", "b1", "pb", 20_101));
    for project in ["pa", "pb"] {
        for service in ["web", "cache"] {
            let _ = ex.backend.api.logs.lock().unwrap().insert(
                container_id(&format!("guard-{project}-{service}-1")),
                vec![format!("{LOG_TEXT} {project} "), format!("{service}\n")],
            );
        }
    }
    ex.backend.api.calls.lock().unwrap().clear();
    ex
}

fn calls(ex: &Executor<Nas>) -> Vec<String> {
    ex.backend.api.calls.lock().unwrap().clone()
}

/// Replace the listed containers of `guard-pa` as `change` says.
fn relist(ex: &Executor<Nas>, change: impl Fn(&mut ComposeProject)) {
    let mut listed = ex.backend.api.projects.lock().unwrap()["guard-pa"].clone();
    change(&mut listed);
    ex.backend.api.put(listed);
}

fn no_log_was_opened(ex: &Executor<Nas>) {
    assert!(!calls(ex).iter().any(|c| c.starts_with("log ")));
}

#[test]
fn logs_come_from_the_container_recorded_for_the_service() {
    let mut ex = executor_with_logs();
    let out = result(send(&mut ex, "key-a", "r1", "pa", logs("cache")));
    assert_eq!(
        out,
        json!({
            "project": "guard-pa",
            "service": "cache",
            "lines": 1,
            "bytes": 23,
            "truncated": false,
            "complete": true,
            "stopped": "end",
            "log": ["app-said-this pa cache"],
        })
    );
    // The project is verified first, then exactly that container is read.
    let read = format!("log {}", container_id("guard-pa-cache-1"));
    assert_eq!(calls(&ex), ["root", "list", &read]);
}

#[test]
fn workers_cannot_read_each_others_logs_in_either_direction() {
    let mut ex = executor_with_logs();
    for (n, (key, target)) in [("key-b", "pa"), ("key-a", "pb")].into_iter().enumerate() {
        let out = send(&mut ex, key, &format!("x{n}"), target, logs("web"));
        assert_eq!(code(&out), Some(RefusalCode::ForeignResource), "{key}");
        // Naming the other worker's container or project as the service of an
        // own project gets no further either.
        let own = if key == "key-a" { "pa" } else { "pb" };
        for (m, service) in [
            format!("guard-{target}-web-1"),
            container_id(&format!("guard-{target}-web-1")),
        ]
        .iter()
        .enumerate()
        {
            ex.backend.api.calls.lock().unwrap().clear();
            let out = send(&mut ex, key, &format!("y{n}{m}"), own, logs(service));
            assert_eq!(code(&out), Some(RefusalCode::InvalidRequest));
            no_log_was_opened(&ex);
        }
        ex.backend.api.calls.lock().unwrap().clear();
    }
    let out = send(&mut ex, "key-b", "z1", "pa", logs("web"));
    assert_eq!(code(&out), Some(RefusalCode::ForeignResource));
    assert_eq!(calls(&ex), [] as [&str; 0]);
}

#[test]
fn logs_need_an_owned_unprotected_project_and_the_role() {
    let mut ex = executor_with_logs();
    let _ = ex.identities.principals.insert(
        "key-obs".into(),
        // The observer role is not enough even for the owner.
        principal("worker-a", &[Role::Observer]),
    );
    let _ = ex.identities.principals.insert(
        "key-admin".into(),
        principal("boss", &[Role::Administrator]),
    );
    let _ = ex
        .ownership
        .protected
        .insert(ResourceRef::new(ResourceKind::ComposeProject, id("pb")));
    for (n, (key, target, want)) in [
        ("key-obs", "pa", RefusalCode::RoleInsufficient),
        ("key-admin", "pa", RefusalCode::GrantRequired),
        ("key-b", "pb", RefusalCode::ProtectedResource),
        ("key-a", "nothing", RefusalCode::Unmanaged),
    ]
    .into_iter()
    .enumerate()
    {
        let out = send(&mut ex, key, &format!("n{n}"), target, logs("web"));
        assert_eq!(code(&out), Some(want), "{key} {target}");
        assert!(matches!(out, Outcome::Refused { .. }));
    }
    assert_eq!(calls(&ex), [] as [&str; 0]);
}

#[test]
fn log_requests_name_one_service_and_a_line_count_in_range() {
    let mut ex = executor_with_logs();
    for (n, params) in [
        json!({}),
        json!({"service": "web", "lines": 0}),
        json!({"service": "web", "lines": 1001}),
        json!({"service": "web", "lines": -1}),
        json!({"service": "web", "follow": true}),
        json!({"service": "web", "container": "x"}),
        json!({"service": "web", "filter": "x"}),
        json!({"service": ["web", "cache"]}),
        json!({"service": "../web"}),
        json!({"service": "*"}),
    ]
    .into_iter()
    .enumerate()
    {
        let op = json!({"action": "compose.logs", "params": params});
        let out = send(&mut ex, "key-a", &format!("n{n}"), "pa", op);
        assert_eq!(code(&out), Some(RefusalCode::InvalidRequest), "{params}");
    }
    assert_eq!(calls(&ex), [] as [&str; 0]);
    let out = send(&mut ex, "key-a", "unknown", "pa", logs("db"));
    assert_eq!(code(&out), Some(RefusalCode::InvalidRequest));
    no_log_was_opened(&ex);
}

#[test]
fn logs_of_a_replaced_or_uncertain_container_are_refused() {
    let conflicts = |ex: &mut Executor<Nas>, what: &str| {
        let out = send(ex, "key-a", "r1", "pa", logs("web"));
        assert_eq!(code(&out), Some(RefusalCode::Conflict), "{what}");
        no_log_was_opened(ex);
    };
    // Recreated: the same name, another container.
    let mut ex = executor_with_logs();
    relist(&ex, |p| {
        for c in p.container_list.as_mut().unwrap() {
            c.container_id = container_id("another");
        }
    });
    conflicts(&mut ex, "duplicate id");
    let mut ex = executor_with_logs();
    relist(&ex, |p| {
        p.container_list.as_mut().unwrap()[0].container_id = container_id("another");
    });
    conflicts(&mut ex, "recreated");
    // The whole project recreated under the same name.
    let mut ex = executor_with_logs();
    relist(&ex, |p| p.create_time = "2026-02-02 00:00:00".into());
    conflicts(&mut ex, "project recreated");
    let mut ex = executor_with_logs();
    let _ = ex.backend.api.projects.lock().unwrap().remove("guard-pa");
    conflicts(&mut ex, "project gone");

    // A record that agrees with the listing but holds a shortened id: Docker
    // would resolve it, so the guard must not send it.
    let mut ex = executor_with_logs();
    let full = container_id("guard-pa-web-1");
    let short = full[..12].to_owned();
    relist(&ex, |p| {
        for c in p.container_list.as_mut().unwrap() {
            if c.container_id == full {
                c.container_id = short.clone();
            }
        }
    });
    for m in ex.ownership.managed.values_mut() {
        m.backend_id = m.backend_id.as_ref().map(|b| b.replace(&full, &short));
    }
    let _ = result(send(&mut ex, "key-a", "s1", "pa", simple("compose.status")));
    conflicts(&mut ex, "short id");
}

#[test]
fn a_template_value_that_cannot_be_redacted_blocks_logs_before_any_is_opened() {
    // Loads, but the guard would change the character in the log text.
    let mut v = config_json();
    v["templates"]["web-cache"]["services"]["web"]["environment"]["KEY"] =
        json!("first-half\u{202e}second-half");
    let mut ex = executor_with(FakeNas::default(), load(v).unwrap(), AuditLog::in_memory());
    let _ = result(create(&mut ex, "key-a", "a1", "pa", 20_001));
    let _ = result(send(&mut ex, "key-a", "s1", "pa", simple("compose.status")));
    // The other service of the project is refused as well.
    for (rid, service) in [("r1", "web"), ("r2", "cache")] {
        let out = send(&mut ex, "key-a", rid, "pa", logs(service));
        assert_eq!(code(&out), Some(RefusalCode::BackendError));
        assert!(!format!("{out:?}").contains("half"));
    }
    no_log_was_opened(&ex);

    // A line break never even loads, and is refused if it got in otherwise.
    for value in ["first-half\nsecond-half", "first-half\rsecond-half"] {
        assert!(with_web(&json!({"environment": {"KEY": value}})).is_err());
        let mut ex = executor_with_logs();
        let templates = &mut ex.backend.config.templates;
        let web = templates
            .get_mut(&id("web-cache"))
            .unwrap()
            .services
            .get_mut("web");
        let _ = web.unwrap().environment.insert("KEY".into(), value.into());
        let out = send(&mut ex, "key-a", "r1", "pa", logs("web"));
        assert!(code(&out).is_some() && !format!("{out:?}").contains("half"));
        assert_eq!(calls(&ex), [] as [&str; 0]);
    }
}

#[test]
fn log_text_reaches_the_owner_only_and_never_the_receipts() {
    let mut ex = executor_with_logs();
    let web = container_id("guard-pa-web-1");
    let lines = (0..300).fold(String::new(), |all, n| all + LOG_TEXT + &format!(" {n}\n"));
    let _ = ex.backend.api.logs.lock().unwrap().insert(
        web.clone(),
        // The template's own environment value is taken out of the text.
        vec![lines, "\u{1b}[31mGREETING=costs $5\u{1b}[0m\u{7}\n".into()],
    );
    let out = result(send(&mut ex, "key-a", "r1", "pa", logs("web")));
    assert_eq!(out["lines"], 200);
    assert_eq!(out["truncated"], true);
    assert_eq!(out["log"][0], format!("{LOG_TEXT} 101"));
    assert_eq!(out["log"][199], "GREETING=[redacted]\u{fffd}");
    let op = json!({"action": "compose.logs", "params": {"service": "web", "lines": 1}});
    assert_eq!(result(send(&mut ex, "key-a", "r2", "pa", op))["lines"], 1);

    // Now the read fails, with an error that quotes the log.
    let _ = ex.backend.api.logs.lock().unwrap().remove(&web);
    let failed = send(&mut ex, "key-a", "r3", "pa", logs("web"));
    assert_eq!(code(&failed), Some(RefusalCode::BackendError));
    assert!(!format!("{failed:?}").contains(LOG_TEXT));

    let receipts = ex.audit.receipts();
    let text = serde_json::to_string(receipts).unwrap();
    for word in [LOG_TEXT, "GREETING", "costs", "redacted"] {
        assert!(!text.contains(word), "{word} in the audit log");
        assert!(!format!("{receipts:?}").contains(word));
    }
    let of = |rid: &str, phase: Phase| {
        let r = receipts
            .iter()
            .find(|r| r.entry.request_id == rid && r.entry.phase == phase)
            .unwrap();
        serde_json::to_value(r.entry.log_read.as_ref().unwrap()).unwrap()
    };
    assert_eq!(of("r1", Phase::Intent), json!({"service": "web"}));
    assert_eq!(
        of("r1", Phase::Outcome),
        json!({"service": "web", "lines": 200, "bytes": out["bytes"], "truncated": true, "complete": false})
    );
    assert_eq!(of("r3", Phase::Outcome), json!({"service": "web"}));
    crate::audit::verify_chain(receipts).unwrap();
}
