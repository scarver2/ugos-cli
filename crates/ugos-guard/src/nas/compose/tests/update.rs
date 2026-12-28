//! `compose.update` through the real executor, against the scripted NAS.

use std::path::{Path, PathBuf};
use std::task::Poll;

use super::*;
use crate::executor::GrantVerifier;
use crate::grant::GrantUse;
use crate::ownership::OwnershipFile;
use crate::request::Request;

const NGINX2: &str = "docker.io/library/nginx:1.28@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// The image id the fake NAS reports for a pinned image. As on a real NAS,
/// it is not the pinned digest.
fn image_id(image: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{}", hex::encode(Sha256::digest(image)))
}

/// How the fake NAS handles one `UpdateProject` call.
pub enum Script {
    /// Replace the containers and run them.
    Run,
    /// Replace the containers, which then exit.
    Exit,
    /// Replace the containers only at that look.
    Late(u32),
    /// Replace the containers, which exit; replace them again at that look
    /// after the call, and run them.
    ExitThenAgain(u32),
    /// Replace the containers, which exit, and lose this image.
    ExitAndLose(&'static str),
    /// Run the new containers, one of which exits after the first look.
    ExitLater,
    /// Replace the containers, with one from another image.
    WrongImage,
    /// Replace the containers, one of which reports no image id.
    NoImageId,
    /// Accept the call and change nothing.
    Ignore,
    /// Replace nothing; the containers that are there run (again).
    Revive,
    /// Replace all containers but one.
    Partial,
    /// Replace the containers under a new project creation time.
    Recreate,
    /// Accept the call and lose the project.
    Vanish,
    /// Run the new containers but answer with an error.
    Error,
    /// Run the new containers and never answer.
    Hang,
    /// Run the new containers and make the next ledger save fail.
    BlockLedger(PathBuf),
}

impl FakeNas {
    /// Time passes: a change that was still under way may land.
    pub fn tick(&self) {
        let mut later = self.later.lock().unwrap();
        if let Some((left, _)) = later.as_mut() {
            *left -= 1;
        }
        if let Some((_, p)) = later.take_if(|(left, _)| *left == 0) {
            self.put(p);
        }
    }

    pub fn record_images(&self, name: &str, doc: &Value) {
        let project = self.projects.lock().unwrap()[name].clone();
        self.record_containers(&project, doc);
    }

    fn record_containers(&self, project: &ComposeProject, doc: &Value) {
        let name = &project.name;
        for c in project.container_list.iter().flatten() {
            let service = &c.container_name[name.len() + 1..c.container_name.len() - 2];
            let image = doc["services"][service]["image"].as_str().unwrap();
            let _ = self
                .images
                .lock()
                .unwrap()
                .insert(c.container_id.clone(), image_id(image));
        }
    }

    pub async fn run_update(&self, name: &str, content: &str) -> Result<(), String> {
        let script = self
            .updates
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Script::Run);
        let doc: Value = serde_json::from_str(content).unwrap();
        let turn = self.calls.lock().unwrap().len();
        let mut p = self.projects.lock().unwrap()[name].clone();
        if matches!(script, Script::Ignore) {
            return Ok(());
        }
        if matches!(script, Script::Vanish) {
            let _ = self.projects.lock().unwrap().remove(name);
            return Ok(());
        }
        let skip = match script {
            Script::Partial => 1,
            Script::Revive => usize::MAX,
            _ => 0,
        };
        for c in p.container_list.iter_mut().flatten().skip(skip) {
            c.container_id = container_id(&format!("{turn}-{}", c.container_name));
        }
        p.status = 1;
        p.run_container_sum = p.container_sum;
        match &script {
            Script::Exit | Script::ExitThenAgain(_) | Script::ExitAndLose(_) => {
                p.status = 2;
                p.run_container_sum -= 1;
            }
            Script::Recreate => p.create_time = "2026-02-02 00:00:00".into(),
            Script::BlockLedger(path) => std::fs::write(path, "").unwrap(),
            _ => {}
        }
        match &script {
            Script::Late(look) => {
                self.record_containers(&p, &doc);
                let _ = self.later.lock().unwrap().insert((*look, p));
                return Ok(());
            }
            Script::ExitThenAgain(look) => {
                let mut again = p.clone();
                for c in again.container_list.iter_mut().flatten() {
                    c.container_id = container_id(&format!("again-{}", c.container_id));
                }
                again.run_container_sum = again.container_sum;
                again.status = 1;
                self.record_containers(&again, &doc);
                let _ = self.later.lock().unwrap().insert((*look, again));
            }
            Script::ExitAndLose(image) => {
                let _ = self.local.lock().unwrap().remove(&image_id(image));
            }
            Script::ExitLater => {
                let mut exited = p.clone();
                exited.run_container_sum -= 1;
                let _ = self.later.lock().unwrap().insert((2, exited));
            }
            _ => {}
        }
        let first = p.container_list.as_ref().unwrap()[0].container_id.clone();
        self.put(p);
        self.record_images(name, &doc);
        let _ = self
            .contents
            .lock()
            .unwrap()
            .insert(name.into(), content.into());
        match script {
            Script::WrongImage => {
                let _ = self.images.lock().unwrap().insert(first, image_id("other"));
                Ok(())
            }
            Script::NoImageId => {
                let _ = self.images.lock().unwrap().remove(&first);
                Ok(())
            }
            Script::Error => Err("secret detail".into()),
            Script::Hang => std::future::pending().await,
            _ => Ok(()),
        }
    }

    fn script(&self, scripts: impl IntoIterator<Item = Script>) {
        self.updates.lock().unwrap().extend(scripts);
    }

    fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    fn doc(&self, name: &str) -> Value {
        serde_json::from_str(&self.contents.lock().unwrap()[name]).unwrap()
    }
}

/// The fixture with a second revision of `web-cache` and approved ids.
fn revisions() -> Value {
    let mut v = config_json();
    v["images"] = json!([NGINX, NGINX2, REDIS]);
    v["image_ids"] = json!({
        NGINX: image_id(NGINX), NGINX2: image_id(NGINX2), REDIS: image_id(REDIS)
    });
    let mut next = v["templates"]["web-cache"].clone();
    next["services"]["web"]["image"] = json!(NGINX2);
    next["services"]["web"]["ports"][0]["container"] = json!(8080);
    next["services"]["web"]["memory_mib"] = json!(512);
    v["templates"]["web-cache-r2"] = next;
    v
}

/// The same, but the second revision differs in command, environment and
/// memory only, so both report the same image ids.
fn same_images() -> Value {
    let mut v = revisions();
    let mut next = v["templates"]["web-cache"].clone();
    next["services"]["web"]["command"] = json!(["nginx-debug"]);
    next["services"]["web"]["environment"] = json!({"MODE": "next"});
    next["services"]["web"]["memory_mib"] = json!(512);
    v["templates"]["web-cache-r2"] = next;
    v
}

/// What an update sends for a revision `create` rendered as `doc`.
fn never_pulling(mut doc: Value) -> Value {
    for service in doc["services"].as_object_mut().unwrap().values_mut() {
        service["pull_policy"] = json!("never");
    }
    doc
}

fn reference(name: &str) -> ResourceRef {
    ResourceRef::new(ResourceKind::ComposeProject, id(name))
}

/// Worker A's `p1`, created from `web-cache` and running.
fn running_with(config: Value) -> Executor<Nas> {
    let mut ex = executor_with(
        FakeNas::default(),
        load(config).unwrap(),
        AuditLog::in_memory(),
    );
    *ex.backend.api.local.lock().unwrap() = [NGINX, NGINX2, REDIS].map(image_id).into();
    let _ = result(create(&mut ex, "key-a", "made", "p1", 20_001));
    let _ = result(send(&mut ex, "key-a", "up", "p1", simple("compose.start")));
    ex
}

fn running() -> Executor<Nas> {
    running_with(revisions())
}

fn to(template: &str) -> Value {
    json!({"action": "compose.update", "params": {"template": template}})
}

fn update(ex: &mut Executor<Nas>, key: &str, rid: &str, project: &str) -> Outcome {
    send(ex, key, rid, project, to("web-cache-r2"))
}

/// How often the NAS was asked to update `p1`.
fn updates_sent(ex: &Executor<Nas>) -> usize {
    let calls = ex.backend.api.mutations();
    calls.iter().filter(|c| *c == "update guard-p1").count()
}

const BEFORE: [&str; 2] = ["create guard-p1", "start guard-p1"];

/// The update is pending: on record with both revisions, and nothing more
/// may happen to the project, without the NAS being asked.
fn assert_pending(ex: &mut Executor<Nas>, rid: &str) {
    let pending = ex.ownership.pending_update(&reference("p1")).unwrap();
    assert_eq!(pending.request.as_str(), rid);
    assert_eq!(pending.template.as_str(), "web-cache-r2");
    let record = ex.ownership.get(&reference("p1")).unwrap();
    assert_eq!(record.template, Some(id("web-cache")));
    let calls = ex.backend.api.call_count();
    for op in [
        simple("compose.status"),
        logs("web"),
        logs("cache"),
        simple("compose.start"),
        simple("compose.stop"),
        simple("compose.restart"),
        simple("compose.remove"),
        to("web-cache-r2"),
        to("web-cache"),
    ] {
        let rid = format!("blocked-{}", ex.audit.receipts().len());
        let out = send(ex, "key-a", &rid, "p1", op);
        assert!(matches!(out, Outcome::Refused { .. }), "{out:?}");
        assert_eq!(code(&out), Some(RefusalCode::Conflict));
    }
    assert_eq!(ex.backend.api.call_count(), calls);
    let batch = json!({"action": "compose.create", "params": {"template": "batch"}});
    let rid = format!("blocked-{}", ex.audit.receipts().len());
    let out = send(ex, "key-a", &rid, "p9", batch);
    assert_eq!(code(&out), Some(RefusalCode::QuotaExceeded));
}

#[test]
fn an_update_moves_the_project_and_keeps_volumes_network_and_ports() {
    let mut ex = running();
    let first = ex.backend.api.doc("guard-p1");
    let made = ex.ownership.get(&reference("p1")).unwrap().clone();
    let old_ids = super::super::Binding::read(&made).unwrap().containers;

    let out = result(update(&mut ex, "key-a", "u1", "p1"));
    assert_eq!(out["template"], "web-cache-r2");
    assert_eq!(out["previous_template"], "web-cache");
    assert_eq!(out["ports"], json!({"http": 20001}));
    assert_eq!(out["image_ids"]["guard-p1-web-1"], image_id(NGINX2));
    let second = ex.backend.api.doc("guard-p1");
    assert_eq!(second["services"]["web"]["image"], NGINX2);
    assert_eq!(second["services"]["web"]["pull_policy"], "never");
    // Creating a project may still pull.
    assert_eq!(first["services"]["web"]["pull_policy"], Value::Null);
    assert_eq!(
        second["services"]["web"]["ports"],
        json!([{"target": 8080, "published": "20001", "protocol": "tcp"}])
    );
    // Compose recreates a volume whose definition changed, so the rendered
    // definition, labels included, must be the very same.
    assert_eq!(second["volumes"], first["volumes"]);
    assert_eq!(second["networks"], first["networks"]);
    assert_eq!(
        second["services"]["cache"]["volumes"],
        first["services"]["cache"]["volumes"]
    );

    let record = ex.ownership.get(&reference("p1")).unwrap().clone();
    assert_eq!(record.template, Some(id("web-cache-r2")));
    assert_eq!(record.owner, made.owner);
    assert_eq!(record.created_by_request, made.created_by_request);
    let binding = super::super::Binding::read(&record).unwrap();
    assert!(
        binding
            .containers
            .values()
            .all(|c| !old_ids.values().any(|o| o == c))
    );
    assert!(ex.ownership.updating_projects.is_empty());

    // The new identity is the one later actions check, also for going back.
    let _ = result(send(&mut ex, "key-a", "s1", "p1", simple("compose.status")));
    let _ = result(send(&mut ex, "key-a", "u2", "p1", to("web-cache")));
    let third = ex.backend.api.doc("guard-p1");
    assert_eq!(third, never_pulling(first));
    let removed = result(send(&mut ex, "key-a", "rm", "p1", simple("compose.remove")));
    assert_eq!(
        removed["volumes_left"],
        json!([volume_name("guard-p1", "data", &id("made"))])
    );
    assert_eq!(
        ex.backend.api.mutations(),
        [
            "create guard-p1",
            "start guard-p1",
            "update guard-p1",
            "update guard-p1",
            "remove guard-p1"
        ]
    );
    assert_eq!(ex.audit.unfinished().len(), 0);
}

#[test]
fn only_the_owner_with_the_role_may_update_and_the_nas_is_not_asked() {
    let mut ex = running();
    let _ = result(create(&mut ex, "key-b", "b1", "pb", 20_101));
    let _ = ex
        .identities
        .principals
        .insert("key-watch".into(), principal("watcher", &[Role::Observer]));
    let ledger = ex.ownership.clone();
    let calls = ex.backend.api.call_count();
    for (key, project, expected) in [
        ("key-b", "p1", RefusalCode::ForeignResource),
        ("key-a", "pb", RefusalCode::ForeignResource),
        ("key-watch", "p1", RefusalCode::RoleInsufficient),
        ("key-a", "nobody", RefusalCode::Unmanaged),
        ("unmapped", "p1", RefusalCode::UnknownPrincipal),
    ] {
        let out = update(&mut ex, key, &format!("{key}-{project}"), project);
        assert_eq!(code(&out), Some(expected), "{key} {project}");
    }
    let out = update(&mut ex, "key-a", "made", "p1");
    assert_eq!(code(&out), Some(RefusalCode::Replay));
    for extra in ["image", "ports", "compose", "volumes", "privileged"] {
        let mut op = to("web-cache-r2");
        op["params"][extra] = json!("x");
        let out = send(&mut ex, "key-a", extra, "p1", op);
        assert_eq!(code(&out), Some(RefusalCode::InvalidRequest), "{extra}");
    }
    assert_eq!(ex.ownership, ledger);
    let _ = ex.ownership.protected.insert(reference("p1"));
    let out = update(&mut ex, "key-a", "protected", "p1");
    assert_eq!(code(&out), Some(RefusalCode::ProtectedResource));
    assert_eq!(ex.backend.api.call_count(), calls);
}

#[test]
fn the_new_revision_replaces_the_old_ones_usage_in_the_quota() {
    // r1 needs 384 MiB and r2 640: r2 fits only if r1 is not counted too.
    let mut v = revisions();
    v["quotas"]["worker-a"]["max_memory_mib"] = json!(704);
    v["quotas"]["worker-a"]["max_projects"] = json!(2);
    let mut ex = running_with(v.clone());
    let batch = json!({"action": "compose.create", "params": {"template": "batch"}});
    let _ = result(send(&mut ex, "key-a", "b", "p2", batch.clone()));
    let _ = result(update(&mut ex, "key-a", "u1", "p1"));

    // With one MiB less, the other project's 64 no longer fit beside it.
    v["quotas"]["worker-a"]["max_memory_mib"] = json!(703);
    let mut ex = running_with(v);
    let _ = result(send(&mut ex, "key-a", "b", "p2", batch));
    let before = ex.ownership.clone();
    let out = update(&mut ex, "key-a", "u1", "p1");
    assert_eq!(code(&out), Some(RefusalCode::QuotaExceeded));
    assert_eq!(ex.ownership, before);
}

#[test]
fn a_revision_that_cannot_be_proven_or_would_touch_data_is_never_sent() {
    type Edit = fn(&mut Value);
    let cases: [(&str, RefusalCode, Edit); 15] = [
        ("unknown revision", RefusalCode::ForbiddenParameter, |v| {
            let _ = v["templates"]
                .as_object_mut()
                .unwrap()
                .remove("web-cache-r2");
        }),
        (
            "current revision edited in place",
            RefusalCode::Conflict,
            |v| {
                v["templates"]["web-cache"]["services"]["web"]["cpu_millis"] = json!(400);
            },
        ),
        ("current revision withdrawn", RefusalCode::Conflict, |v| {
            let _ = v["templates"].as_object_mut().unwrap().remove("web-cache");
        }),
        (
            "no id for the new image",
            RefusalCode::ForbiddenParameter,
            |v| {
                let _ = v["image_ids"].as_object_mut().unwrap().remove(NGINX2);
            },
        ),
        (
            "no id for the old image",
            RefusalCode::ForbiddenParameter,
            |v| {
                let _ = v["image_ids"].as_object_mut().unwrap().remove(NGINX);
            },
        ),
        (
            "old image runs under another id",
            RefusalCode::Conflict,
            |v| {
                v["image_ids"][NGINX] = json!(image_id("other"));
            },
        ),
        ("added service", RefusalCode::ForbiddenParameter, |v| {
            let r2 = &mut v["templates"]["web-cache-r2"];
            r2["services"]["more"] = r2["services"]["cache"].clone();
        }),
        ("dropped volume", RefusalCode::ForbiddenParameter, |v| {
            let r2 = &mut v["templates"]["web-cache-r2"];
            r2["volumes"] = json!({});
            r2["services"]["cache"]["mounts"] = json!([]);
        }),
        ("added volume", RefusalCode::ForbiddenParameter, |v| {
            v["templates"]["web-cache-r2"]["volumes"]["more"] = json!({"size_mib": 1});
        }),
        (
            "other volume budget",
            RefusalCode::ForbiddenParameter,
            |v| {
                v["templates"]["web-cache-r2"]["volumes"]["data"]["size_mib"] = json!(1024);
            },
        ),
        (
            "volume no longer mounted",
            RefusalCode::ForbiddenParameter,
            |v| {
                v["templates"]["web-cache-r2"]["services"]["cache"]["mounts"] = json!([]);
            },
        ),
        (
            "volume mounted elsewhere",
            RefusalCode::ForbiddenParameter,
            |v| {
                v["templates"]["web-cache-r2"]["services"]["cache"]["mounts"][0]["target"] =
                    json!("/other");
            },
        ),
        ("another port name", RefusalCode::InvalidRequest, |v| {
            v["templates"]["web-cache-r2"]["services"]["web"]["ports"][0]["name"] = json!("web");
        }),
        (
            "host port left the range",
            RefusalCode::ForbiddenParameter,
            |v| {
                v["quotas"]["worker-a"]["ports"]["first"] = json!(20002);
            },
        ),
        ("no quota", RefusalCode::QuotaExceeded, |v| {
            let _ = v["quotas"].as_object_mut().unwrap().remove("worker-a");
        }),
    ];
    for (what, expected, edit) in cases {
        let mut ex = running();
        let before = ex.ownership.clone();
        let mut v = revisions();
        edit(&mut v);
        ex.backend.config = load(v).unwrap();
        let out = update(&mut ex, "key-a", "u1", "p1");
        assert_eq!(code(&out), Some(expected), "{what}: {out:?}");
        assert_eq!(ex.backend.api.mutations(), BEFORE, "{what}");
        // Nothing was sent, so nothing is left pending.
        assert_eq!(ex.ownership, before, "{what}");
    }
}

#[test]
fn an_isolated_network_cannot_be_opened_by_an_update() {
    let mut v = revisions();
    let mut open = v["templates"]["batch"].clone();
    open["internal_network"] = json!(false);
    v["templates"]["batch-open"] = open;
    let mut ex = running_with(v);
    let batch = json!({"action": "compose.create", "params": {"template": "batch"}});
    let _ = result(send(&mut ex, "key-a", "b", "p2", batch));
    let _ = result(send(&mut ex, "key-a", "b2", "p2", simple("compose.start")));
    let out = send(&mut ex, "key-a", "u1", "p2", to("batch-open"));
    assert_eq!(code(&out), Some(RefusalCode::ForbiddenParameter));
}

#[test]
fn a_project_that_is_not_as_recorded_and_running_is_not_updated() {
    type Edit = fn(&FakeNas);
    let cases: [(&str, Edit); 7] = [
        ("stopped", |nas| {
            let mut p = nas.projects.lock().unwrap()["guard-p1"].clone();
            p.run_container_sum = 1;
            nas.put(p);
        }),
        ("replaced container", |nas| {
            let mut p = nas.projects.lock().unwrap()["guard-p1"].clone();
            p.container_list.as_mut().unwrap()[0].container_id = "new".into();
            nas.put(p);
        }),
        ("gone", |nas| nas.projects.lock().unwrap().clear()),
        ("new image not loaded", |nas| {
            let _ = nas.local.lock().unwrap().remove(&image_id(NGINX2));
        }),
        ("old image no longer loaded", |nas| {
            let _ = nas.local.lock().unwrap().remove(&image_id(NGINX));
        }),
        ("unchanged image no longer loaded", |nas| {
            let _ = nas.local.lock().unwrap().remove(&image_id(REDIS));
        }),
        ("no image ids reported", |nas| {
            nas.images
                .lock()
                .unwrap()
                .values_mut()
                .for_each(String::clear);
        }),
    ];
    for (what, edit) in cases {
        let mut ex = running();
        let before = ex.ownership.clone();
        edit(&ex.backend.api);
        let out = update(&mut ex, "key-a", "u1", "p1");
        assert_eq!(code(&out), Some(RefusalCode::Conflict), "{what}");
        assert_eq!(ex.backend.api.mutations(), BEFORE, "{what}");
        assert_eq!(ex.ownership, before, "{what}");
    }
    let mut ex = running();
    let out = send(&mut ex, "key-a", "same", "p1", to("web-cache"));
    assert_eq!(code(&out), Some(RefusalCode::InvalidRequest));
}

#[test]
fn an_ambiguous_update_stays_pending_and_is_never_repeated_or_rolled_back() {
    for script in [
        Script::WrongImage,
        Script::NoImageId,
        Script::Ignore,
        Script::Partial,
        Script::Recreate,
        Script::Vanish,
        Script::Error,
    ] {
        let mut ex = running();
        ex.backend.api.script([script]);
        let out = update(&mut ex, "key-a", "u1", "p1");
        let Outcome::Failed { refusal } = &out else {
            panic!("expected failure, got {out:?}");
        };
        assert_eq!(refusal.code, RefusalCode::BackendError);
        assert!(refusal.message.contains("uncertain"));
        assert!(!refusal.message.contains("secret"));
        assert_eq!(
            ex.backend.api.mutations(),
            [BEFORE[0], BEFORE[1], "update guard-p1"]
        );
        assert_pending(&mut ex, "u1");
        // Another worker is not held up by it.
        let batch = json!({"action": "compose.create", "params": {"template": "batch"}});
        let _ = result(send(&mut ex, "key-b", "other", "pb", batch));
    }
}

/// The id of the container `p1`'s `web` service has now.
fn web_container(ex: &Executor<Nas>) -> String {
    let projects = ex.backend.api.projects.lock().unwrap();
    super::super::container_ids(&projects["guard-p1"])["guard-p1-web-1"].clone()
}

#[test]
fn logs_follow_the_project_to_the_containers_an_update_leaves() {
    // The new containers after an update, those of the rollback after one
    // that failed, and never those from before.
    for scripts in [vec![], vec![Script::Exit]] {
        let mut ex = running();
        let before = web_container(&ex);
        let rolled_back = !scripts.is_empty();
        ex.backend.api.script(scripts);
        let out = update(&mut ex, "key-a", "u1", "p1");
        assert_eq!(
            matches!(out, Outcome::Failed { .. }),
            rolled_back,
            "{out:?}"
        );
        let now = web_container(&ex);
        assert_ne!(now, before);
        *ex.backend.api.logs.lock().unwrap() = [(before, "old\n"), (now.clone(), "now\n")]
            .map(|(id, text)| (id, vec![text.to_owned()]))
            .into();
        let out = result(send(&mut ex, "key-a", "l1", "p1", logs("web")));
        assert_eq!(out["log"], json!(["now"]));
        let read: Vec<_> = calls(&ex)
            .into_iter()
            .filter(|c| c.starts_with("log "))
            .collect();
        assert_eq!(read, [format!("log {now}")]);
    }
}

#[test]
fn an_update_that_lands_late_is_waited_for() {
    let mut ex = running();
    ex.backend.api.script([Script::Late(3)]);
    let _ = result(update(&mut ex, "key-a", "u1", "p1"));
}

#[test]
fn a_revision_that_starts_and_then_exits_is_rolled_back() {
    let mut ex = running();
    ex.backend.api.script([Script::ExitLater]);
    let out = update(&mut ex, "key-a", "u1", "p1");
    assert_eq!(code(&out), Some(RefusalCode::BackendError));
    assert_eq!(ex.backend.api.mutations().len(), 4);
    assert!(ex.ownership.updating_projects.is_empty());
}

#[test]
fn a_revision_that_does_not_run_is_rolled_back_once() {
    let mut ex = running();
    let first = ex.backend.api.doc("guard-p1");
    ex.backend.api.script([Script::Exit]);
    let out = update(&mut ex, "key-a", "u1", "p1");
    let Outcome::Failed { refusal } = &out else {
        panic!("expected failure, got {out:?}");
    };
    assert!(refusal.message.contains("back on web-cache"), "{refusal}");
    assert_eq!(ex.backend.api.doc("guard-p1"), never_pulling(first));
    assert_eq!(
        ex.backend.api.mutations(),
        [BEFORE[0], BEFORE[1], "update guard-p1", "update guard-p1"]
    );
    // Settled: the record names the old revision with its new containers.
    assert!(ex.ownership.updating_projects.is_empty());
    let record = ex.ownership.get(&reference("p1")).unwrap();
    assert_eq!(record.template, Some(id("web-cache")));
    let _ = result(send(&mut ex, "key-a", "s", "p1", simple("compose.status")));
    let _ = result(update(&mut ex, "key-a", "u2", "p1"));
}

#[test]
fn a_rollback_that_is_not_proven_stays_pending() {
    for script in [
        Script::Exit,
        Script::WrongImage,
        Script::Ignore,
        Script::Error,
    ] {
        let mut ex = running();
        ex.backend.api.script([Script::Exit, script]);
        let out = update(&mut ex, "key-a", "u1", "p1");
        assert_eq!(code(&out), Some(RefusalCode::BackendError));
        assert_eq!(ex.backend.api.mutations().len(), 4);
        assert_pending(&mut ex, "u1");
    }
}

#[test]
fn failed_containers_that_run_after_all_are_not_taken_for_a_rollback() {
    // Two ids for the same services, so only the container ids tell.
    let mut v = revisions();
    v["templates"]["web-cache-r2"]["services"] = v["templates"]["web-cache"]["services"].clone();
    let mut ex = running_with(v);
    ex.backend.api.script([Script::Exit, Script::Revive]);
    let out = update(&mut ex, "key-a", "u1", "p1");
    assert_eq!(code(&out), Some(RefusalCode::BackendError));
    assert_pending(&mut ex, "u1");
}

#[test]
fn an_update_between_revisions_with_the_same_images_needs_new_containers() {
    let mut ex = running_with(same_images());
    let _ = result(update(&mut ex, "key-a", "u1", "p1"));
    let record = ex.ownership.get(&reference("p1")).unwrap();
    assert_eq!(record.template, Some(id("web-cache-r2")));
    assert!(ex.ownership.updating_projects.is_empty());

    for script in [Script::Ignore, Script::Partial] {
        let mut ex = running_with(same_images());
        ex.backend.api.script([script]);
        let out = update(&mut ex, "key-a", "u1", "p1");
        assert_eq!(code(&out), Some(RefusalCode::BackendError));
        assert_eq!(ex.backend.api.mutations().len(), 3);
        assert_pending(&mut ex, "u1");
    }
}

#[test]
fn no_rollback_is_sent_between_revisions_that_image_ids_cannot_tell_apart() {
    // One service that image ids cannot tell apart is enough.
    let mut mixed = revisions();
    mixed["templates"]["web-cache-r2"]["services"]["cache"]["memory_mib"] = json!(129);
    for config in [same_images(), mixed] {
        // The update stays failed, or UGOS acts on it once more later.
        for script in [Script::Exit, Script::ExitThenAgain(6)] {
            let mut ex = running_with(config.clone());
            ex.backend.api.script([script]);
            let out = update(&mut ex, "key-a", "u1", "p1");
            let Outcome::Failed { refusal } = &out else {
                panic!("expected failure, got {out:?}");
            };
            assert_eq!(refusal.code, RefusalCode::BackendError);
            for part in [
                "no rollback was sent",
                "cannot tell the two revisions apart",
            ] {
                assert!(refusal.message.contains(part), "{refusal}");
            }
            assert_eq!(updates_sent(&ex), 1);
            assert_pending(&mut ex, "u1");
            ex.backend.api.tick();
            assert!(ex.backend.api.later.lock().unwrap().is_none());
            assert_pending(&mut ex, "u1");
            assert_eq!(updates_sent(&ex), 1);
        }
    }
}

#[test]
fn an_update_that_lands_after_the_last_look_stays_pending() {
    for config in [revisions(), same_images()] {
        let mut ex = running_with(config);
        let late = super::super::update::SETTLE_READS + 1;
        ex.backend.api.script([Script::Late(late)]);
        let out = update(&mut ex, "key-a", "u1", "p1");
        assert_eq!(code(&out), Some(RefusalCode::BackendError));
        assert_pending(&mut ex, "u1");
        ex.backend.api.tick();
        assert!(ex.backend.api.later.lock().unwrap().is_none());
        assert_pending(&mut ex, "u1");
        assert_eq!(ex.backend.api.mutations().len(), 3);
    }
}

#[test]
fn an_update_that_lands_again_around_the_rollback_is_never_recorded_as_it() {
    // Before the first look at the rollback, and between two looks.
    for (look, rollback) in [(6, Script::Ignore), (6, Script::Run), (7, Script::Run)] {
        let mut ex = running();
        ex.backend
            .api
            .script([Script::ExitThenAgain(look), rollback]);
        let out = update(&mut ex, "key-a", "u1", "p1");
        assert_eq!(code(&out), Some(RefusalCode::BackendError));
        assert_eq!(ex.backend.api.mutations().len(), 4);
        assert_pending(&mut ex, "u1");
    }

    // After the rollback was proven, the record no longer matches.
    let mut ex = running();
    ex.backend
        .api
        .script([Script::ExitThenAgain(8), Script::Run]);
    let out = update(&mut ex, "key-a", "u1", "p1");
    assert_eq!(code(&out), Some(RefusalCode::BackendError));
    assert!(ex.ownership.updating_projects.is_empty());
    ex.backend.api.tick();
    assert!(ex.backend.api.later.lock().unwrap().is_none());
    for (rid, op) in [
        ("s", simple("compose.status")),
        ("x", simple("compose.stop")),
        ("rm", simple("compose.remove")),
        ("u2", to("web-cache-r2")),
    ] {
        let out = send(&mut ex, "key-a", rid, "p1", op);
        assert_eq!(code(&out), Some(RefusalCode::Conflict), "{rid}");
    }
    assert_eq!(ex.backend.api.mutations().len(), 4);
}

#[test]
fn no_rollback_is_sent_unless_the_old_images_are_confirmed_present() {
    for (script, fails_after) in [
        (Script::ExitAndLose(NGINX), None),
        (Script::ExitAndLose(REDIS), None),
        // The preflight looks twice, once per revision.
        (Script::Exit, Some(2)),
    ] {
        let mut ex = running();
        *ex.backend.api.local_fails_after.lock().unwrap() = fails_after;
        ex.backend.api.script([script]);
        let out = update(&mut ex, "key-a", "u1", "p1");
        let Outcome::Failed { refusal } = &out else {
            panic!("expected failure, got {out:?}");
        };
        assert_eq!(refusal.code, RefusalCode::BackendError);
        assert!(
            refusal.message.contains("no rollback was sent"),
            "{refusal}"
        );
        assert!(!refusal.message.contains("secret"));
        assert_eq!(ex.backend.api.mutations().len(), 3);
        assert_pending(&mut ex, "u1");
    }

    // The same failure before the update refuses it and changes nothing.
    let mut ex = running();
    let before = ex.ownership.clone();
    *ex.backend.api.local_fails_after.lock().unwrap() = Some(1);
    let out = update(&mut ex, "key-a", "u1", "p1");
    assert!(matches!(out, Outcome::Failed { .. }), "{out:?}");
    assert_eq!(ex.backend.api.mutations(), BEFORE);
    assert_eq!(ex.ownership, before);
}

/// Keep the ledger and the receipts of `ex` in a fresh directory.
fn persist(ex: &mut Executor<Nas>, tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("compose-update-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    ex.audit = AuditLog::open(dir.join("audit.jsonl")).unwrap();
    let file = OwnershipFile::new(dir.join("ledger.json"));
    file.save(&ex.ownership).unwrap();
    ex.ownership_file = Some(file);
    dir
}

fn reopen(dir: &Path, api: FakeNas) -> Executor<Nas> {
    let audit = AuditLog::open(dir.join("audit.jsonl")).unwrap();
    let mut ex = executor_with(api, load(revisions()).unwrap(), audit);
    let file = OwnershipFile::new(dir.join("ledger.json"));
    ex.ownership = file.load().unwrap();
    ex.ownership_file = Some(file);
    ex
}

#[test]
fn a_crash_after_either_dispatch_leaves_the_update_pending_on_disk() {
    for (tag, scripts, sent) in [
        ("crash", vec![Script::Hang], 3),
        ("crash-back", vec![Script::Exit, Script::Hang], 4),
    ] {
        let mut ex = running();
        let dir = persist(&mut ex, tag);
        ex.backend.api.script(scripts);
        let body = json!({"schema": 1, "request_id": "u1",
            "resource": {"kind": "compose_project", "id": "p1"}, "op": to("web-cache-r2")})
        .to_string();
        // The guard dies while UGOS has not answered.
        block(async {
            let who = TransportIdentity("key-a".into());
            let mut call = Box::pin(ex.handle(&who, &body));
            std::future::poll_fn(|cx| {
                assert!(call.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        });
        assert_eq!(ex.backend.api.mutations().len(), sent);

        let mut ex = reopen(&dir, ex.backend.api);
        assert_eq!(ex.audit.unfinished().len(), 1);
        let out = update(&mut ex, "key-a", "u1", "p1");
        assert_eq!(code(&out), Some(RefusalCode::Replay));
        assert_pending(&mut ex, "u1");
        assert_eq!(ex.backend.api.mutations().len(), sent);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_failed_intent_sends_nothing_and_a_failed_ledger_save_stays_pending() {
    let mut ex = running();
    let dir = persist(&mut ex, "intent");
    let before = ex.ownership.clone();
    std::fs::create_dir(dir.join("audit.jsonl")).unwrap();
    let out = update(&mut ex, "key-a", "u1", "p1");
    assert!(matches!(out, Outcome::Refused { .. }));
    assert_eq!(ex.ownership, before);
    assert_eq!(ex.ownership_file.as_ref().unwrap().load().unwrap(), before);
    assert_eq!(ex.backend.api.mutations(), BEFORE);
    std::fs::remove_dir_all(dir).unwrap();

    for (tag, first) in [("save", None), ("save-back", Some(Script::Exit))] {
        let mut ex = running();
        let dir = persist(&mut ex, tag);
        let block = Script::BlockLedger(dir.join("ledger.json.tmp"));
        ex.backend.api.script(first.into_iter().chain([block]));
        let out = update(&mut ex, "key-a", "u1", "p1");
        assert!(matches!(out, Outcome::Failed { .. }));
        std::fs::remove_file(dir.join("ledger.json.tmp")).unwrap();
        let mut ex = reopen(&dir, ex.backend.api);
        assert_pending(&mut ex, "u1");
        std::fs::remove_dir_all(dir).unwrap();
    }
}

struct AcceptAll;

impl GrantVerifier for AcceptAll {
    fn verify(
        &mut self,
        _: &str,
        _: &Request,
        _: &str,
        _: &str,
        _: u64,
    ) -> Result<GrantUse, Refusal> {
        Ok(serde_json::from_value(json!({
            "key_id": "k", "nonce": "n", "not_before": 0, "expires": 1
        }))
        .unwrap())
    }
}

#[test]
fn an_administrators_granted_update_stays_the_owners_project() {
    let ex = running();
    let first = ex.backend.api.doc("guard-p1");
    let mut identities = ex.identities;
    let _ = identities.principals.insert(
        "key-owner".into(),
        principal("owner", &[Role::Administrator]),
    );
    let mut ex = Executor {
        identities,
        policy: ex.policy,
        ownership: ex.ownership,
        ownership_file: None,
        audit: ex.audit,
        backend: ex.backend,
        grants: AcceptAll,
        now: ex.now,
    };
    let mut body = json!({"schema": 1, "request_id": "u1",
        "resource": {"kind": "compose_project", "id": "p1"}, "op": to("web-cache-r2")});
    let who = TransportIdentity("key-owner".into());
    let bare = block(ex.handle(&who, &body.to_string())).outcome;
    assert_eq!(code(&bare), Some(RefusalCode::GrantRequired));
    body["request_id"] = json!("u2");
    body["grant"] = json!("g");
    // The administrator has no compose quota; the owner's is what counts.
    let _ = result(block(ex.handle(&who, &body.to_string())).outcome);
    let record = ex.ownership.get(&reference("p1")).unwrap();
    assert_eq!(record.owner, id("worker-a"));
    let second = ex.backend.api.doc("guard-p1");
    assert_eq!(second["networks"], first["networks"]);
    assert_eq!(second["volumes"], first["volumes"]);
}

#[test]
fn image_ids_must_be_digests_of_allowlisted_images() {
    assert!(load(revisions()).is_ok());
    for (image, value) in [
        ("busybox:latest", image_id("x")),
        (NGINX, "sha256:short".into()),
        (NGINX, "a".repeat(64)),
        (NGINX, format!("sha256:{}", "A".repeat(64))),
        (NGINX, String::new()),
    ] {
        let mut v = revisions();
        v["image_ids"][image] = json!(value);
        assert!(load(v).is_err(), "{image} {value}");
    }
    // A configuration from before revisions still loads.
    assert!(config().image_ids.is_empty());
}
