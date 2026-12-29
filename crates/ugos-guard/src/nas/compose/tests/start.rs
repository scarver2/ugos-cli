//! Create, start and restart run the approved images or leave a pending mark.

use super::update::{image_id, persist, reference, revisions, running_with};
use super::*;

/// Runs after the fake NAS did a call on the named project.
pub type After = Box<dyn FnOnce(&FakeNas, &str) -> Result<(), String> + Send>;

impl FakeNas {
    pub fn then(&self, name: &str) -> Result<(), String> {
        let after = self.after.lock().unwrap().take();
        after.map_or(Ok(()), |f| f(self, name))
    }

    fn change(&self, name: &str, f: impl FnOnce(&mut ComposeProject)) {
        f(self.projects.lock().unwrap().get_mut(name).unwrap());
    }

    fn report_image(&self, container: &str, image: Option<&str>) {
        let mut images = self.images.lock().unwrap();
        let key = container_id(container);
        let _ = match image {
            Some(image) => images.insert(key, image_id(image)),
            None => images.remove(&key),
        };
    }
}

const RUNS: [&str; 2] = ["compose.start", "compose.restart"];

fn made(ex: &Executor<Nas>) -> usize {
    ex.backend.api.mutations().len()
}

/// Every action on `p1` is refused without asking the NAS.
fn assert_blocked(ex: &mut Executor<Nas>) {
    let calls = ex.backend.api.calls.lock().unwrap().len();
    for action in [
        "compose.status",
        "compose.start",
        "compose.stop",
        "compose.restart",
        "compose.remove",
    ] {
        let out = send(ex, "key-a", &format!("b-{action}"), "p1", simple(action));
        assert_eq!(code(&out), Some(RefusalCode::Conflict), "{action}");
    }
    assert_eq!(ex.backend.api.calls.lock().unwrap().len(), calls);
    let batch = json!({"action": "compose.create", "params": {"template": "batch"}});
    let out = send(ex, "key-a", "b-more", "p9", batch);
    assert_eq!(code(&out), Some(RefusalCode::QuotaExceeded));
}

#[test]
fn a_proven_start_and_restart_report_the_image_ids_and_leave_nothing_pending() {
    for action in RUNS {
        let mut ex = running_with(revisions());
        let before = ex.ownership.clone();
        let out = result(send(&mut ex, "key-a", "r", "p1", simple(action)));
        assert_eq!(out["running"], 2);
        assert_eq!(out["image_ids"]["guard-p1-web-1"], image_id(NGINX));
        assert_eq!(out["image_ids"]["guard-p1-cache-1"], image_id(REDIS));
        assert_eq!(ex.ownership, before);
    }
}

#[test]
fn a_job_that_finishes_is_a_proven_start() {
    let mut ex = running_with(revisions());
    *ex.backend.api.after.lock().unwrap() = Some(Box::new(|nas, name| {
        nas.change(name, |p| {
            p.status = 2;
            p.run_container_sum = 1;
        });
        Ok(())
    }));
    let out = result(send(&mut ex, "key-a", "r", "p1", simple("compose.start")));
    assert_eq!(
        (&out["running"], &out["containers"]),
        (&json!(1), &json!(2))
    );
    assert!(ex.ownership.updating_projects.is_empty());
}

#[test]
fn an_image_that_is_not_proven_first_is_never_started() {
    type Edit = fn(&mut Executor<Nas>);
    let cases: [(&str, RefusalCode, Edit); 6] = [
        ("no approved id", RefusalCode::ForbiddenParameter, |ex| {
            let _ = ex.backend.config.image_ids.remove(REDIS);
        }),
        ("other approved id", RefusalCode::Conflict, |ex| {
            let _ = ex
                .backend
                .config
                .image_ids
                .insert(NGINX.into(), image_id("other"));
        }),
        ("wrong image reported", RefusalCode::Conflict, |ex| {
            ex.backend.api.report_image("guard-p1-web-1", Some("other"));
        }),
        ("no image reported", RefusalCode::Conflict, |ex| {
            ex.backend.api.report_image("guard-p1-web-1", None);
        }),
        ("image not on the NAS", RefusalCode::Conflict, |ex| {
            let _ = ex
                .backend
                .api
                .local
                .lock()
                .unwrap()
                .remove(&image_id(REDIS));
        }),
        ("images not listed", RefusalCode::BackendError, |ex| {
            *ex.backend.api.local_fails_after.lock().unwrap() = Some(0);
        }),
    ];
    for action in RUNS {
        for (what, expected, edit) in &cases {
            let mut ex = running_with(revisions());
            let (before, calls) = (ex.ownership.clone(), made(&ex));
            edit(&mut ex);
            let out = send(&mut ex, "key-a", "r", "p1", simple(action));
            assert_eq!(code(&out), Some(*expected), "{action}: {what}");
            assert_eq!(made(&ex), calls, "{action}: {what}");
            // Nothing was sent, so nothing is pending and it can be stopped.
            assert_eq!(ex.ownership, before, "{action}: {what}");
            let _ = result(send(&mut ex, "key-a", "x", "p1", simple("compose.stop")));
        }
    }
}

#[test]
fn an_ambiguous_start_or_restart_stays_pending_and_is_never_repeated() {
    type Case = fn(&FakeNas, &str) -> Result<(), String>;
    let cases: [(&str, Case); 6] = [
        ("error", |_, _| Err("secret detail".into())),
        ("wrong image", |nas, _| {
            nas.report_image("guard-p1-web-1", Some("other"));
            Ok(())
        }),
        ("no image id", |nas, _| {
            nas.report_image("guard-p1-web-1", None);
            Ok(())
        }),
        ("replaced container, right image", |nas, name| {
            nas.report_image("new", Some(NGINX));
            nas.change(name, |p| {
                let list = p.container_list.as_mut().unwrap();
                let web = list
                    .iter_mut()
                    .find(|c| c.container_name == "guard-p1-web-1");
                web.unwrap().container_id = container_id("new");
            });
            Ok(())
        }),
        ("other creation time", |nas, name| {
            nas.change(name, |p| p.create_time = "2026-02-02 00:00:00".into());
            Ok(())
        }),
        ("gone", |nas, _| {
            nas.projects.lock().unwrap().clear();
            Ok(())
        }),
    ];
    for action in RUNS {
        for (what, case) in cases {
            let mut ex = running_with(revisions());
            let calls = made(&ex);
            *ex.backend.api.after.lock().unwrap() = Some(Box::new(case));
            let out = send(&mut ex, "key-a", "r", "p1", simple(action));
            let Outcome::Failed { refusal } = &out else {
                panic!("{action}, {what}: expected failure, got {out:?}");
            };
            assert_eq!(refusal.code, RefusalCode::BackendError, "{what}");
            assert!(refusal.message.contains("uncertain"), "{refusal}");
            assert!(!refusal.message.contains("secret"));
            assert_eq!(made(&ex), calls + 1, "{action}: {what}");
            let pending = ex.ownership.pending_update(&reference("p1")).unwrap();
            assert_eq!(pending.request, id("r"));
            assert_eq!(pending.template, id("web-cache"));
            assert_blocked(&mut ex);
        }
    }
}

#[test]
fn the_pending_mark_is_on_disk_before_the_call_and_gone_after_proof() {
    for (i, action) in RUNS.into_iter().enumerate() {
        let mut ex = running_with(revisions());
        let dir = persist(&mut ex, &format!("run-{i}"));
        let file = dir.join("ledger.json");
        let seen = file.clone();
        *ex.backend.api.after.lock().unwrap() = Some(Box::new(move |_, _| {
            let ledger = crate::ownership::OwnershipFile::new(seen).load().unwrap();
            assert_eq!(
                ledger.updating_projects[&id("p1")].template,
                id("web-cache")
            );
            Ok(())
        }));
        let _ = result(send(&mut ex, "key-a", "r", "p1", simple(action)));
        assert!(ex.backend.api.after.lock().unwrap().is_none());
        let ledger = crate::ownership::OwnershipFile::new(file).load().unwrap();
        assert!(ledger.updating_projects.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();

        // An intent that cannot be written sends nothing and marks nothing.
        let dir = persist(&mut ex, &format!("run-intent-{i}"));
        let (before, calls) = (ex.ownership.clone(), made(&ex));
        std::fs::create_dir(dir.join("audit.jsonl")).unwrap();
        let out = send(&mut ex, "key-a", "r2", "p1", simple(action));
        assert!(matches!(out, Outcome::Refused { .. }), "{out:?}");
        assert_eq!((ex.ownership.clone(), made(&ex)), (before, calls));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_create_needs_approved_local_images_and_never_pulls() {
    type Edit = fn(&mut Executor<Nas>);
    let cases: [(&str, RefusalCode, Edit); 3] = [
        ("no approved id", RefusalCode::ForbiddenParameter, |ex| {
            let _ = ex.backend.config.image_ids.remove(REDIS);
        }),
        ("image not on the NAS", RefusalCode::Conflict, |ex| {
            let _ = ex
                .backend
                .api
                .local
                .lock()
                .unwrap()
                .remove(&image_id(REDIS));
        }),
        ("images not listed", RefusalCode::BackendError, |ex| {
            *ex.backend.api.local_fails_after.lock().unwrap() = Some(0);
        }),
    ];
    for (what, expected, edit) in cases {
        let mut ex = executor();
        edit(&mut ex);
        let out = create(&mut ex, "key-a", "c", "p1", 20_001);
        assert_eq!(code(&out), Some(expected), "{what}");
        assert_eq!(made(&ex), 0, "{what}");
        assert!(ex.ownership.managed.is_empty(), "{what}");
    }
    let mut ex = executor();
    let out = result(create(&mut ex, "key-a", "c", "p1", 20_001));
    assert_eq!(out["image_ids"]["guard-p1-web-1"], image_id(NGINX));
    let text = ex.backend.api.contents.lock().unwrap()["guard-p1"].clone();
    let doc: Value = serde_json::from_str(&text).unwrap();
    for service in doc["services"].as_object().unwrap().values() {
        assert_eq!(service["pull_policy"], "never");
    }
}

#[test]
fn a_created_project_with_an_unproven_image_stays_unresolved() {
    for image in [Some("other"), None] {
        let mut ex = executor();
        *ex.backend.api.after.lock().unwrap() = Some(Box::new(move |nas, _| {
            nas.report_image("guard-p1-web-1", image);
            Ok(())
        }));
        let out = create(&mut ex, "key-a", "c", "p1", 20_001);
        assert_eq!(code(&out), Some(RefusalCode::Conflict));
        let record = ex.ownership.get(&reference("p1")).unwrap();
        assert_eq!(record.backend_id, None);
        let out = send(&mut ex, "key-a", "s", "p1", simple("compose.start"));
        assert_eq!(code(&out), Some(RefusalCode::Conflict));
        assert_eq!(ex.backend.api.mutations(), ["create guard-p1"]);
    }
}
