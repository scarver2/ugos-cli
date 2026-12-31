//! Create and start run the approved images or leave a pending mark.

use super::update::{image_id, persist, reference, revisions, running_with, to};
use super::*;

/// Runs after the fake NAS did a call on the named project.
pub type After = Box<dyn FnOnce(&FakeNas, &str) -> Result<(), String> + Send>;

impl FakeNas {
    pub fn then(&self, name: &str) -> Result<(), String> {
        let after = self.after.lock().unwrap().take();
        after.map_or(Ok(()), |f| f(self, name))
    }

    pub fn change(&self, name: &str, f: impl FnOnce(&mut ComposeProject)) {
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

fn sent(ex: &Executor<Nas>) -> usize {
    ex.backend.api.mutations().len()
}

fn start(ex: &mut Executor<Nas>, rid: &str) -> Outcome {
    send(ex, "key-a", rid, "p1", simple("compose.start"))
}

/// Worker A's `p1`, created and never started.
fn stopped() -> Executor<Nas> {
    let mut ex = running_with(revisions());
    let _ = result(send(&mut ex, "key-a", "down", "p1", simple("compose.stop")));
    ex
}

fn set(nas: &FakeNas, name: &str, status: i64, running: i64) {
    nas.change(name, |p| {
        p.status = status;
        p.run_container_sum = running;
    });
}

/// Put `p1` as it is after the start back to stopped, to run again at `look`.
fn lands_at(nas: &FakeNas, name: &str, look: u32) {
    let started = nas.projects.lock().unwrap()[name].clone();
    set(nas, name, 0, 0);
    *nas.later.lock().unwrap() = Some((look, started));
}

/// The start `r` was sent once, is on record, and blocks everything else.
fn assert_pending(ex: &mut Executor<Nas>, calls: usize, what: &str) {
    assert_eq!(sent(ex), calls + 1, "{what}");
    let pending = ex.ownership.pending_update(&reference("p1")).unwrap();
    assert_eq!(pending.request, id("r"), "{what}");
    assert_eq!(pending.template, id("web-cache"), "{what}");
    let asked = ex.backend.api.calls.lock().unwrap().len();
    for action in [
        "compose.status",
        "compose.start",
        "compose.stop",
        "compose.restart",
        "compose.remove",
    ] {
        let rid = format!("b-{}", ex.audit.receipts().len());
        let out = send(ex, "key-a", &rid, "p1", simple(action));
        assert_eq!(code(&out), Some(RefusalCode::Conflict), "{what}: {action}");
    }
    assert_eq!(ex.backend.api.calls.lock().unwrap().len(), asked);
    let batch = json!({"action": "compose.create", "params": {"template": "batch"}});
    let rid = format!("b-{}", ex.audit.receipts().len());
    let out = send(ex, "key-a", &rid, "p9", batch);
    assert_eq!(code(&out), Some(RefusalCode::QuotaExceeded), "{what}");
}

#[test]
fn a_start_seen_going_from_stopped_to_running_is_proven() {
    // At once, or as late as leaves two looks at it.
    for late in [None, Some(3), Some(9)] {
        let mut ex = stopped();
        let before = ex.ownership.clone();
        if let Some(look) = late {
            *ex.backend.api.after.lock().unwrap() = Some(Box::new(move |nas, name| {
                lands_at(nas, name, look);
                Ok(())
            }));
        }
        let out = result(start(&mut ex, "r"));
        assert_eq!(out["running"], 2);
        assert_eq!(out["image_ids"]["guard-p1-web-1"], image_id(NGINX));
        assert_eq!(out["image_ids"]["guard-p1-cache-1"], image_id(REDIS));
        assert_eq!(ex.ownership, before);
    }
}

#[test]
fn a_job_seen_running_and_then_finished_is_proven_and_one_never_seen_is_not() {
    let mut ex = stopped();
    *ex.backend.api.after.lock().unwrap() = Some(Box::new(|nas, name| {
        let mut finished = nas.projects.lock().unwrap()[name].clone();
        (finished.status, finished.run_container_sum) = (2, 1);
        *nas.later.lock().unwrap() = Some((2, finished));
        Ok(())
    }));
    let out = result(start(&mut ex, "r"));
    assert_eq!(
        (&out["running"], &out["containers"]),
        (&json!(1), &json!(2))
    );
    assert!(ex.ownership.updating_projects.is_empty());

    // Only one of the two was ever seen running.
    let mut ex = stopped();
    let calls = sent(&ex);
    *ex.backend.api.after.lock().unwrap() = Some(Box::new(|nas, name| {
        set(nas, name, 2, 1);
        Ok(())
    }));
    let out = start(&mut ex, "r");
    assert_eq!(code(&out), Some(RefusalCode::BackendError));
    assert_pending(&mut ex, calls, "half started");
}

#[test]
fn a_job_is_finished_only_after_five_identical_looks() {
    let (up, one, other, none) = ((1, 2), (2, 1), (3, 1), (2, 0));
    let settled: [&[(i64, i64)]; 3] = [
        &[up, one, one, one, one, one],
        &[up, none, none, none, none, none],
        // Changing at first, then the same five times.
        &[up, one, none, other, one, one, one, one, one],
    ];
    let moving: [&[(i64, i64)]; 4] = [
        // Never more than four alike: the count changes, the status changes,
        // or it runs in full again in between.
        &[up, one, none, one, none, one, none, one, none, one],
        &[up, one, other, one, other, one, other, one, other, one],
        &[up, one, one, one, one, none, none, none, none, one],
        &[up, one, one, one, one, up, one, one, one, one],
    ];
    for (proven, looks) in settled
        .iter()
        .map(|l| (true, l))
        .chain(moving.iter().map(|l| (false, l)))
    {
        let mut ex = stopped();
        let calls = sent(&ex);
        let states = looks.to_vec();
        *ex.backend.api.after.lock().unwrap() = Some(Box::new(move |nas, _| {
            nas.states.lock().unwrap().extend(states);
            Ok(())
        }));
        let out = start(&mut ex, "r");
        if proven {
            let last = looks[looks.len() - 1].1;
            assert_eq!(result(out)["running"], last, "{looks:?}");
            assert!(ex.ownership.updating_projects.is_empty());
        } else {
            assert_eq!(code(&out), Some(RefusalCode::BackendError), "{looks:?}");
            assert_pending(&mut ex, calls, &format!("{looks:?}"));
        }
    }
}

#[test]
fn a_start_that_changes_nothing_or_lands_too_late_stays_pending() {
    // UGOS accepts the call and does nothing, or acts after the last look
    // that could prove it.
    for late in [None, Some(10), Some(11)] {
        let mut ex = stopped();
        let calls = sent(&ex);
        *ex.backend.api.after.lock().unwrap() = Some(Box::new(move |nas, name| {
            match late {
                Some(look) => lands_at(nas, name, look),
                None => set(nas, name, 0, 0),
            }
            Ok(())
        }));
        let out = start(&mut ex, "r");
        assert_eq!(code(&out), Some(RefusalCode::BackendError), "{late:?}");
        assert_pending(&mut ex, calls, &format!("{late:?}"));
        ex.backend.api.tick();
        assert!(ex.backend.api.later.lock().unwrap().is_none());
        assert_pending(&mut ex, calls, &format!("{late:?}, landed"));
    }
}

#[test]
fn a_start_needs_a_stopped_project_and_a_restart_is_always_refused() {
    for running in [2, 1] {
        let mut ex = running_with(revisions());
        set(
            &ex.backend.api,
            "guard-p1",
            2 - i64::from(running == 2),
            running,
        );
        let (before, calls) = (ex.ownership.clone(), sent(&ex));
        let out = start(&mut ex, "r");
        assert_eq!(code(&out), Some(RefusalCode::Conflict));
        let out = send(&mut ex, "key-a", "again", "p1", simple("compose.restart"));
        let Outcome::Failed { refusal } = &out else {
            panic!("expected failure, got {out:?}");
        };
        assert_eq!(refusal.code, RefusalCode::ForbiddenParameter);
        assert!(refusal.message.contains("stop the project"), "{refusal}");
        assert_eq!((ex.ownership.clone(), sent(&ex)), (before, calls));
        // The way the message names works.
        let _ = result(send(&mut ex, "key-a", "x", "p1", simple("compose.stop")));
        let _ = result(start(&mut ex, "y"));
    }
}

#[test]
fn a_project_whose_compose_file_may_pull_or_log_without_end_is_never_started() {
    for (marker, says) in [
        ("never_pulls", "allow pulling"),
        ("logs_capped", "not cap its logs"),
    ] {
        let mut ex = stopped();
        let key = reference("p1").to_string();
        let record = ex.ownership.managed.get_mut(&key).unwrap();
        let mut binding: Value = serde_json::from_str(record.backend_id.as_ref().unwrap()).unwrap();
        // As written by a guard from before it did that.
        assert_eq!(
            binding.as_object_mut().unwrap().remove(marker),
            Some(json!(true))
        );
        record.backend_id = Some(binding.to_string());
        let (before, calls) = (ex.ownership.clone(), sent(&ex));
        let out = start(&mut ex, "r");
        let Outcome::Failed { refusal } = &out else {
            panic!("expected failure, got {out:?}");
        };
        assert_eq!(refusal.code, RefusalCode::Conflict);
        assert!(refusal.message.contains(says), "{refusal}");
        assert_eq!((ex.ownership.clone(), sent(&ex)), (before, calls));
        // It can still be removed and made again.
        let _ = result(send(&mut ex, "key-a", "rm", "p1", simple("compose.remove")));
        let _ = result(create(&mut ex, "key-a", "new", "p1", 20_001));
        let _ = result(start(&mut ex, "s"));
    }
}

#[test]
fn an_updated_project_can_be_started_again() {
    let mut ex = running_with(revisions());
    let to = json!({"action": "compose.update", "params": {"template": "web-cache-r2"}});
    let _ = result(send(&mut ex, "key-a", "u", "p1", to));
    let _ = result(send(&mut ex, "key-a", "x", "p1", simple("compose.stop")));
    let _ = result(start(&mut ex, "s"));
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
    for (what, expected, edit) in cases {
        let mut ex = stopped();
        let (before, calls) = (ex.ownership.clone(), sent(&ex));
        edit(&mut ex);
        let out = start(&mut ex, "r");
        assert_eq!(code(&out), Some(expected), "{what}");
        assert_eq!(sent(&ex), calls, "{what}");
        // Nothing was sent, so nothing is pending and it can be removed.
        assert_eq!(ex.ownership, before, "{what}");
        let _ = result(send(&mut ex, "key-a", "x", "p1", simple("compose.remove")));
    }
}

#[test]
fn an_ambiguous_start_stays_pending_and_is_never_repeated() {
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
    for (what, case) in cases {
        let mut ex = stopped();
        let calls = sent(&ex);
        *ex.backend.api.after.lock().unwrap() = Some(Box::new(case));
        let out = start(&mut ex, "r");
        let Outcome::Failed { refusal } = &out else {
            panic!("{what}: expected failure, got {out:?}");
        };
        assert_eq!(refusal.code, RefusalCode::BackendError, "{what}");
        assert!(refusal.message.contains("uncertain"), "{refusal}");
        assert!(!refusal.message.contains("secret"));
        assert_pending(&mut ex, calls, what);
    }
}

#[test]
fn the_pending_mark_is_on_disk_before_the_call_and_gone_after_proof() {
    let mut ex = stopped();
    let dir = persist(&mut ex, "run");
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
    let _ = result(start(&mut ex, "r"));
    assert!(ex.backend.api.after.lock().unwrap().is_none());
    let ledger = crate::ownership::OwnershipFile::new(file).load().unwrap();
    assert!(ledger.updating_projects.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();

    // An intent that cannot be written sends nothing and marks nothing.
    let dir = persist(&mut ex, "run-intent");
    let (before, calls) = (ex.ownership.clone(), sent(&ex));
    std::fs::create_dir(dir.join("audit.jsonl")).unwrap();
    let out = start(&mut ex, "r2");
    assert!(matches!(out, Outcome::Refused { .. }), "{out:?}");
    assert_eq!((ex.ownership.clone(), sent(&ex)), (before, calls));
    std::fs::remove_dir_all(dir).unwrap();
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
        assert_eq!(sent(&ex), 0, "{what}");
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

#[test]
fn nothing_that_grows_is_sent_without_room_at_the_last_moment() {
    let refused = |ex: &mut Executor<Nas>, op: Value| {
        let (calls, before) = (sent(ex), ex.ownership.clone());
        ex.backend.roomy = false;
        let out = send(ex, "key-a", "no-room", "p1", op.clone());
        assert_eq!(code(&out), Some(RefusalCode::BackendError), "{op}");
        assert!(format!("{out:?}").contains("headroom"), "{op}: {out:?}");
        assert_eq!(sent(ex), calls, "{op}");
        // Known not to have been sent, so nothing is left to reconcile.
        assert_eq!(ex.ownership, before, "{op}");
        ex.backend.roomy = true;
    };
    let mut ex = executor();
    refused(
        &mut ex,
        json!({"action": "compose.create", "params": {"template": "web-cache", "ports": {"http": 20001}}}),
    );
    refused(&mut stopped(), simple("compose.start"));
    let mut ex = running_with(revisions());
    refused(&mut ex, to("web-cache-r2"));
}
