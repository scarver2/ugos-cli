//! Judge the file modes OpenSSH checks before it accepts a key.
//!
//! The UGOS API does not expose them, and this client has no SSH access by
//! design, so the report itself can only say `unavailable`. A person who
//! collected the modes and owners some other way, for example with `stat` on
//! the NAS, can have them judged here. Only modes and ownership go in: never
//! a key, a path or a listing.
//!
//! OpenSSH with `StrictModes` (its default) refuses a key when the home
//! folder, `~/.ssh` or `authorized_keys` can be written by anyone but the
//! account, or belongs to someone other than the account or root. That is a
//! `fail`. Modes that are tighter than that requires but looser than the
//! usual `700`/`700`/`600` are a `warn`. A community report says UGOS resets
//! these modes after a reboot or a change in the web UI; that is why the
//! check exists, and it is not validated here.

use crate::types::doctor::{Evidence, Finding, PathMeta, SshPath, Status};

/// Permission bits that let the group or others write.
const GROUP_OTHER_WRITE: u32 = 0o022;

/// Permission bits for the group or others at all.
const GROUP_OTHER_ANY: u32 = 0o077;

/// What one path's metadata means, worst first.
fn judge(meta: &PathMeta) -> (Status, String) {
    let name = meta.role.as_str();
    let mode = meta.mode & 0o7777;
    if !meta.owned_by_account && !meta.owned_by_root {
        return (
            Status::Fail,
            format!("{name} belongs to neither the account nor root"),
        );
    }
    if mode & GROUP_OTHER_WRITE != 0 {
        return (
            Status::Fail,
            format!("{name} is {mode:03o}: the group or others can write to it"),
        );
    }
    // The home folder may be readable by others; sshd accepts that and many
    // systems ship it so.
    if meta.role != SshPath::Home && mode & GROUP_OTHER_ANY != 0 {
        return (
            Status::Warn,
            format!("{name} is {mode:03o}: others can read it"),
        );
    }
    (Status::Pass, format!("{name} is {mode:03o}"))
}

const fn rank(s: Status) -> u8 {
    match s {
        Status::Fail => 4,
        Status::Unavailable => 3,
        Status::Warn => 2,
        Status::Pass => 1,
        Status::Unknown | Status::NotApplicable => 0,
    }
}

/// Judge the metadata of the three paths. A path left out makes the result
/// `unavailable`, unless another path already fails.
#[must_use]
pub fn key_permissions(meta: &[PathMeta], now: i64) -> Finding {
    let mut status = Status::Pass;
    let mut parts = Vec::new();
    let mut absent = Vec::new();
    for role in [SshPath::Home, SshPath::SshDir, SshPath::AuthorizedKeys] {
        if let Some(m) = meta.iter().find(|m| m.role == role) {
            let (s, text) = judge(m);
            if rank(s) > rank(status) {
                status = s;
            }
            parts.push(text);
        } else {
            absent.push(role.as_str());
            if rank(Status::Unavailable) > rank(status) {
                status = Status::Unavailable;
            }
        }
    }
    let missing = (!absent.is_empty()).then(|| format!("metadata of {}", absent.join(", ")));
    let next_step = match status {
        Status::Fail => Some(
            "With the owner's approval, record owners and modes for rollback. For an ownership failure, restore the intended account or root as owner. For unsafe modes, tighten permissions (700, 700, 600).".to_owned(),
        ),
        Status::Warn => Some(
            "sshd accepts this; tighten to 700 and 600 when convenient, with the \
             owner's agreement"
                .to_owned(),
        ),
        Status::Unavailable => {
            Some("collect the mode and owner of the missing paths, not their content".to_owned())
        }
        _ => None,
    };
    Finding {
        id: "ssh.key_permissions".into(),
        status,
        evidence: Evidence::SourceDerived,
        observed_at: now,
        detail: if parts.is_empty() {
            "no metadata was given".into()
        } else {
            parts.join("; ")
        },
        missing,
        next_step,
    }
}
