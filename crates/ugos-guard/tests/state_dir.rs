//! The state directory: links, ownership and modes, the lock, and replay
//! across a restart.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::mpsc;
use std::time::Duration;

use serde_json::json;
use ugos_guard::RefusalCode;
use ugos_guard::audit::Phase;
use ugos_guard::executor::{Executor, NoGrants};
use ugos_guard::policy::Policy;
use ugos_guard::state::{AUDIT_FILE, Loaded, OWNERSHIP_FILE, StateDir, StateError};

use common::{Fake, TempDir, block, code, count, identities, req, set_mode, vm_create, who};

fn executor(loaded: Loaded) -> (Executor<Fake, NoGrants>, ugos_guard::state::StateLock) {
    let Loaded {
        lock,
        ownership,
        ownership_file,
        audit,
    } = loaded;
    let ex = Executor {
        identities: identities(),
        policy: Policy::default(),
        ownership,
        ownership_file: Some(ownership_file),
        audit,
        backend: Fake::default(),
        grants: NoGrants,
        now: || 1_700_000_000,
    };
    (ex, lock)
}

#[test]
fn a_private_directory_opens_and_paths_are_canonical() {
    let tmp = TempDir::new("open");
    let dir = StateDir::open(tmp.path()).unwrap();
    assert_eq!(dir.root(), std::fs::canonicalize(tmp.path()).unwrap());
    // The probe used to learn the uid leaves nothing behind.
    assert_eq!(std::fs::read_dir(dir.root()).unwrap().count(), 0);
    // Opened again through a `..` detour, it is the same directory.
    let detour = tmp.path().join("sub");
    std::fs::create_dir(&detour).unwrap();
    let again = StateDir::open(detour.join("..")).unwrap();
    assert_eq!(again.root(), dir.root());
}

#[test]
fn state_file_names_must_be_plain() {
    let tmp = TempDir::new("names");
    let dir = StateDir::open(tmp.path()).unwrap();
    for bad in [
        "../audit.jsonl",
        "a/b",
        "/etc/passwd",
        "",
        ".hidden",
        "..",
        "a b",
    ] {
        assert!(
            matches!(dir.file(bad), Err(StateError::BadName(_))),
            "{bad:?}"
        );
    }
    assert!(dir.file("grant-nonces.json").is_ok());
}

#[test]
fn a_missing_directory_is_refused() {
    let tmp = TempDir::new("missing");
    assert!(StateDir::open(tmp.path().join("nope")).is_err());
}

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn a_symlinked_directory_is_refused() {
        let tmp = TempDir::new("dirlink");
        let real = tmp.path().join("real");
        std::fs::create_dir(&real).unwrap();
        set_mode(&real, 0o700);
        let link = tmp.path().join("link");
        symlink(&real, &link).unwrap();
        assert!(matches!(StateDir::open(&link), Err(StateError::Symlink(_))));
        assert!(StateDir::open(&real).is_ok());
    }

    #[test]
    fn group_or_world_writable_directories_and_files_are_refused() {
        let tmp = TempDir::new("modes");
        for mode in [0o770, 0o707, 0o777, 0o720] {
            set_mode(tmp.path(), mode);
            assert!(
                matches!(StateDir::open(tmp.path()), Err(StateError::Writable(_))),
                "{mode:o}"
            );
        }
        set_mode(tmp.path(), 0o755);
        let dir = StateDir::open(tmp.path()).unwrap();
        dir.initialize().unwrap();
        let record = dir.root().join(OWNERSHIP_FILE);
        for mode in [0o620, 0o602, 0o666] {
            set_mode(&record, mode);
            assert!(
                matches!(dir.file(OWNERSHIP_FILE), Err(StateError::Writable(_))),
                "{mode:o}"
            );
            assert!(dir.load().is_err());
        }
        set_mode(&record, 0o600);
        assert!(dir.load().is_ok());
    }

    #[test]
    fn a_state_file_owned_by_another_account_is_refused() {
        // A system file the test account does not own, hard-linked in: a
        // hard link is no symbolic link, but it keeps the file's owner. Where
        // the kernel refuses the link (Linux with protected_hardlinks), there
        // is nothing to check.
        let tmp = TempDir::new("owner");
        let dir = StateDir::open(tmp.path()).unwrap();
        let hard = dir.root().join(OWNERSHIP_FILE);
        if std::fs::hard_link("/etc/hosts", &hard).is_ok() {
            assert!(matches!(
                dir.file(OWNERSHIP_FILE),
                Err(StateError::NotOwned(_))
            ));
            assert!(dir.load().is_err());
        }
        // A directory owned by another account cannot be opened either. (A
        // read-only root, as on macOS, is refused as an I/O error instead.)
        assert!(matches!(
            StateDir::open("/"),
            Err(StateError::NotOwned(_) | StateError::Io(_))
        ));
    }

    #[test]
    fn symlinked_state_files_are_refused() {
        for name in [OWNERSHIP_FILE, AUDIT_FILE, ugos_guard::state::LOCK_FILE] {
            let tmp = TempDir::new("filelink");
            let dir = StateDir::open(tmp.path()).unwrap();
            let elsewhere = TempDir::new("elsewhere");
            let target = elsewhere.path().join("x");
            std::fs::write(&target, "").unwrap();
            set_mode(&target, 0o600);
            symlink(&target, dir.root().join(name)).unwrap();
            assert!(matches!(dir.load(), Err(StateError::Symlink(_))), "{name}");
            // A dangling link is refused as well, never followed to create.
            std::fs::remove_file(&target).unwrap();
            assert!(matches!(dir.load(), Err(StateError::Symlink(_))), "{name}");
            assert!(!target.exists(), "{name} was followed");
        }
    }

    #[test]
    fn a_record_swapped_for_a_link_between_requests_is_refused() {
        let tmp = TempDir::new("swap");
        let dir = StateDir::open(tmp.path()).unwrap();
        dir.initialize().unwrap();
        {
            let (mut ex, _lock) = executor(dir.load().unwrap());
            let out = block(ex.handle(&who("key-a"), &req("r1", "vm", "dev-1", vm_create())));
            assert_eq!(code(&out.outcome), None);
        }
        // Someone with write access to the directory replaces the record by
        // a link to a forged one that hands the VM to worker-b.
        let forged = TempDir::new("forged");
        let fake = forged.path().join("ownership.json");
        let text = std::fs::read_to_string(dir.root().join(OWNERSHIP_FILE))
            .unwrap()
            .replace("worker-a", "worker-b");
        std::fs::write(&fake, text).unwrap();
        set_mode(&fake, 0o600);
        std::fs::remove_file(dir.root().join(OWNERSHIP_FILE)).unwrap();
        symlink(&fake, dir.root().join(OWNERSHIP_FILE)).unwrap();
        assert!(matches!(dir.load(), Err(StateError::Symlink(_))));
    }

    #[test]
    fn saved_state_stays_private_whatever_the_umask() {
        use std::os::unix::fs::MetadataExt;
        let tmp = TempDir::new("private");
        let dir = StateDir::open(tmp.path()).unwrap();
        dir.initialize().unwrap();
        let (mut ex, lock) = executor(dir.load().unwrap());
        let out = block(ex.handle(&who("key-a"), &req("r1", "vm", "dev-1", vm_create())));
        assert_eq!(code(&out.outcome), None);
        drop(ex);
        drop(lock);
        for name in [OWNERSHIP_FILE, AUDIT_FILE] {
            let mode = std::fs::metadata(dir.root().join(name)).unwrap().mode();
            assert_eq!(mode & 0o077, 0, "{name} is {mode:o}");
        }
        // And the next request can still use them.
        assert!(dir.load().is_ok());
    }
}

#[test]
fn a_second_executor_cannot_take_the_lock() {
    let tmp = TempDir::new("lock");
    let a = StateDir::open(tmp.path()).unwrap();
    a.initialize().unwrap();
    let b = StateDir::open(tmp.path()).unwrap();
    let held = a.try_load().unwrap();
    assert!(matches!(b.try_load(), Err(StateError::Locked)));
    assert!(matches!(b.try_lock(), Err(StateError::Locked)));
    drop(held);
    assert!(b.try_load().is_ok());
}

#[test]
fn a_waiting_request_sees_what_the_first_one_wrote() {
    let tmp = TempDir::new("race");
    let dir = StateDir::open(tmp.path()).unwrap();
    dir.initialize().unwrap();
    let first = dir.load().unwrap();
    let (tx, rx) = mpsc::channel();
    let other = dir;
    let waiter = std::thread::spawn(move || {
        tx.send("waiting").unwrap();
        // Blocks until the first request lets go of the lock.
        let (mut ex, _lock) = executor(other.load().unwrap());
        // Same VM id, a different principal: must see the first one's create.
        let out = block(ex.handle(&who("key-b"), &req("r2", "vm", "dev-1", vm_create())));
        code(&out.outcome)
    });
    assert_eq!(rx.recv().unwrap(), "waiting");
    std::thread::sleep(Duration::from_millis(100));
    assert!(!waiter.is_finished(), "the second request did not wait");
    let (mut ex, lock) = executor(first);
    let out = block(ex.handle(&who("key-a"), &req("r1", "vm", "dev-1", vm_create())));
    assert_eq!(code(&out.outcome), None);
    drop(ex);
    drop(lock);
    assert_eq!(waiter.join().unwrap(), Some(RefusalCode::AlreadyExists));
}

#[test]
fn replay_is_refused_across_a_restart() {
    let tmp = TempDir::new("replay");
    let dir = StateDir::open(tmp.path()).unwrap();
    dir.initialize().unwrap();
    let body = req("once-only", "vm", "dev-1", vm_create());
    {
        let (mut ex, _lock) = executor(dir.load().unwrap());
        assert_eq!(code(&block(ex.handle(&who("key-a"), &body)).outcome), None);
    }
    for key in ["key-a", "key-b", "key-owner"] {
        // A fresh process: everything comes back from disk.
        let (mut ex, _lock) = executor(StateDir::open(tmp.path()).unwrap().load().unwrap());
        let out = block(ex.handle(&who(key), &body));
        assert_eq!(code(&out.outcome), Some(RefusalCode::Replay), "{key}");
        // Even a different action under a used id is a replay.
        let other = req(
            "once-only",
            "vm",
            "dev-1",
            json!({"action": "vm.stop", "params": {}}),
        );
        let out = block(ex.handle(&who(key), &other));
        assert_eq!(code(&out.outcome), Some(RefusalCode::Replay), "{key}");
        assert_eq!(ex.backend.calls(), Vec::<String>::new());
    }
    let (ex, _lock) = executor(dir.load().unwrap());
    assert_eq!(count(&ex.audit, Phase::Intent), 1);
    assert_eq!(count(&ex.audit, Phase::Refused), 6);
}

#[test]
fn only_owner_initialization_creates_the_ledger_and_log() {
    for missing in [OWNERSHIP_FILE, AUDIT_FILE] {
        let tmp = TempDir::new("lost");
        let dir = StateDir::open(tmp.path()).unwrap();
        assert!(dir.try_load().is_err());
        dir.initialize().unwrap();
        {
            let (mut ex, _lock) = executor(dir.load().unwrap());
            let response = block(ex.handle(&who("key-a"), &req("r1", "vm", "lab", vm_create())));
            assert_eq!(code(&response.outcome), None);
        }
        let lost = dir.root().join(missing);
        std::fs::remove_file(&lost).unwrap();
        let reopened = StateDir::open(tmp.path()).unwrap();
        assert!(reopened.initialize().is_err());
        assert!(reopened.load().is_err());
        assert!(reopened.try_load().is_err());
        assert!(!lost.exists());
    }
}

#[test]
fn an_existing_temp_file_is_never_truncated_or_removed() {
    let tmp = TempDir::new("stale");
    let dir = StateDir::open(tmp.path()).unwrap();
    dir.initialize().unwrap();
    let loaded = dir.load().unwrap();
    let stale = dir.root().join("ownership.json.tmp");
    std::fs::write(&stale, "evidence").unwrap();
    let (mut ex, _lock) = executor(loaded);
    let out = block(ex.handle(&who("key-a"), &req("r1", "vm", "lab", vm_create())));
    assert_eq!(code(&out.outcome), Some(RefusalCode::BackendError));
    assert_eq!(std::fs::read_to_string(&stale).unwrap(), "evidence");
    assert!(ex.ownership.managed.is_empty());
    assert!(
        ex.ownership_file
            .as_ref()
            .unwrap()
            .load()
            .unwrap()
            .managed
            .is_empty()
    );
}

#[cfg(unix)]
#[test]
fn symlink_at_scratch_path_never_reaches_its_target() {
    let tmp = TempDir::new("scratch-link");
    let dir = StateDir::open(tmp.path()).unwrap();
    dir.initialize().unwrap();
    let loaded = dir.load().unwrap();
    let target = dir.root().join("unrelated");
    let scratch = dir.root().join("ownership.json.tmp");
    std::fs::write(&target, "untouched").unwrap();
    std::os::unix::fs::symlink(&target, &scratch).unwrap();
    assert!(loaded.ownership_file.save(&loaded.ownership).is_err());
    assert!(scratch.is_symlink());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
}

#[test]
fn failed_rename_removes_only_the_new_temporary_file() {
    let tmp = TempDir::new("rename");
    let dest = tmp.path().join(OWNERSHIP_FILE);
    std::fs::create_dir(&dest).unwrap();
    let file = ugos_guard::ownership::OwnershipFile::new(&dest);
    assert!(
        file.save(&ugos_guard::ownership::Ownership::default())
            .is_err()
    );
    assert!(dest.is_dir());
    assert!(!tmp.path().join("ownership.json.tmp").exists());
}

#[test]
fn damaged_ledger_cannot_default_to_unprotected_state() {
    let tmp = TempDir::new("missing-fields");
    let dir = StateDir::open(tmp.path()).unwrap();
    dir.initialize().unwrap();
    for text in [
        "{}",
        r#"{"managed":{}}"#,
        r#"{"protected":[]}"#,
        r#"{"managed":{},"protected":[],"bad":1}"#,
    ] {
        std::fs::write(dir.root().join(OWNERSHIP_FILE), text).unwrap();
        assert!(dir.load().is_err());
    }
}

#[cfg(unix)]
#[test]
fn unsafe_ancestors_and_replaced_roots_are_refused_before_lock_creation() {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new("ancestor");
    let root = tmp.path().join("state");
    let replacement = tmp.path().join("other");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&replacement).unwrap();
    set_mode(&root, 0o700);
    set_mode(&replacement, 0o700);
    let dir = StateDir::open(&root).unwrap();
    set_mode(tmp.path(), 0o777);
    assert!(matches!(
        StateDir::open(&root),
        Err(StateError::Writable(_))
    ));
    assert!(dir.try_lock().is_err());
    set_mode(tmp.path(), 0o700);
    std::fs::rename(&root, tmp.path().join("moved")).unwrap();
    symlink(&replacement, &root).unwrap();
    assert!(dir.try_load().is_err());
    assert_eq!(std::fs::read_dir(&replacement).unwrap().count(), 0);
    std::fs::remove_file(&root).unwrap();
    std::fs::rename(&replacement, &root).unwrap();
    assert!(matches!(dir.lock(), Err(StateError::Swapped(_))));
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
}
