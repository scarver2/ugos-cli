//! The guard's own record of which resources it manages and for whom.
//!
//! A resource is managed only because the guard created it and wrote it down
//! here. Nothing on the NAS side (a name prefix, a label, a description)
//! makes a resource managed, because anyone with the web UI can set those.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::capacity::Reservation;
use crate::id::{CanonicalId, ResourceRef};
use crate::principal::PrincipalId;
use crate::refusal::{Refusal, RefusalCode};

/// One managed resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Managed {
    /// The resource.
    pub resource: ResourceRef,
    /// Who it belongs to.
    pub owner: PrincipalId,
    /// The NAS's own id for it, when that differs from the canonical id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_id: Option<String>,
    /// The template it was made from, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<CanonicalId>,
    /// Seconds since the Unix epoch at creation.
    pub created_at: u64,
    /// The request that created it.
    pub created_by_request: CanonicalId,
}

/// Resource sizes captured when UGOS confirmed VM creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmAllocation {
    /// Virtual CPUs assigned.
    pub vcpus: u32,
    /// Memory assigned in MiB.
    pub memory_mib: u64,
    /// Disk assigned in GiB.
    pub disk_gib: u64,
}

/// A Compose update or start that may have reached UGOS and has not been
/// settled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingUpdate {
    /// The request that began it.
    pub request: CanonicalId,
    /// The revision it moves to. The managed record keeps the one before; a
    /// start names that same one.
    pub template: CanonicalId,
    /// What the new revision is given, beside what the old one was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved: Option<Reservation>,
    /// Whether this is a start, which is given nothing new.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub start: bool,
}

/// Managed and protected resources.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ownership {
    /// Managed resources by reference.
    #[serde(deserialize_with = "crate::unique_map::deserialize")]
    pub managed: BTreeMap<String, Managed>,
    /// Resources no action may touch, whoever asks.
    pub protected: BTreeSet<ResourceRef>,
    /// Allocations keyed by canonical VM id, independent of later template edits.
    #[serde(default)]
    pub vm_allocations: BTreeMap<CanonicalId, VmAllocation>,
    /// Internal IDs for which an authorized retirement has begun.
    #[serde(default)]
    pub retiring_vms: BTreeSet<String>,
    /// Updates and starts begun and not settled, by canonical project id. No action may
    /// touch such a project until an operator has reconciled it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub updating_projects: BTreeMap<CanonicalId, PendingUpdate>,
    /// Snapshots and reverts begun and not settled: the request, by canonical
    /// VM id. One may still add a snapshot, so no action may touch such a VM
    /// until an operator has reconciled it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unsettled_vms: BTreeMap<CanonicalId, CanonicalId>,
    /// What each managed resource was given, written before it was requested.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reservations: BTreeMap<String, Reservation>,
    /// Storage of volumes that removed projects left behind, by project and
    /// the request that made it. It counts until an operator has made sure
    /// the volumes are gone and takes the entry out.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub left_behind: BTreeMap<String, Reservation>,
}

fn key(resource: &ResourceRef) -> String {
    resource.to_string()
}

impl Ownership {
    /// List unresolved VM requests, including reservations made before an
    /// intent could be written. The flag means dispatch was possible, not
    /// that the NAS actually created a VM. Use the complete verified log.
    pub fn pending_vm_creates<'a>(
        &'a self,
        audit: &'a crate::audit::AuditLog,
    ) -> impl Iterator<Item = (&'a Managed, bool)> + 'a {
        self.managed
            .values()
            .filter(|m| m.resource.kind == crate::id::ResourceKind::Vm && m.backend_id.is_none())
            .map(move |m| {
                let has_intent = audit.receipts().iter().any(|r| {
                    r.entry.phase == crate::audit::Phase::Intent
                        && r.entry.request_id == m.created_by_request.as_str()
                        && r.entry.resource == m.resource.to_string()
                });
                (m, has_intent)
            })
    }

    /// The record for `resource`, if managed.
    #[must_use]
    pub fn get(&self, resource: &ResourceRef) -> Option<&Managed> {
        self.managed.get(&key(resource))
    }

    /// The unsettled update or start of `resource`, if it is a project with one.
    #[must_use]
    pub fn pending_update(&self, resource: &ResourceRef) -> Option<&PendingUpdate> {
        (resource.kind == crate::id::ResourceKind::ComposeProject)
            .then(|| self.updating_projects.get(&resource.id))
            .flatten()
    }

    /// What nobody recorded a size for: managed resources, and projects with
    /// an unsettled update. Nothing may grow while there is any.
    #[must_use]
    pub fn unaccounted(&self) -> BTreeSet<String> {
        let resources = self.managed.keys();
        let updates = self
            .updating_projects
            .iter()
            .filter(|(_, p)| p.reserved.is_none() && !p.start)
            .map(|(id, _)| ResourceRef::new(crate::id::ResourceKind::ComposeProject, id.clone()));
        resources
            .filter(|key| !self.reservations.contains_key(*key))
            .cloned()
            .chain(updates.map(|resource| key(&resource)))
            .collect()
    }

    /// Whether `resource` is protected.
    #[must_use]
    pub fn is_protected(&self, resource: &ResourceRef) -> bool {
        self.protected.contains(resource)
    }

    /// Resources of `owner`, in a stable order.
    pub fn owned_by<'a>(&'a self, owner: &'a PrincipalId) -> impl Iterator<Item = &'a Managed> {
        self.managed.values().filter(move |m| &m.owner == owner)
    }

    /// Record a new managed resource.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::AlreadyExists`] when the resource is already
    /// recorded, and [`RefusalCode::ProtectedResource`] when it is protected.
    pub fn insert(&mut self, entry: Managed) -> Result<(), Refusal> {
        if self.is_protected(&entry.resource) {
            return Err(Refusal::new(
                RefusalCode::ProtectedResource,
                "a protected resource cannot become managed",
            ));
        }
        let k = key(&entry.resource);
        if self.managed.contains_key(&k) {
            return Err(Refusal::new(
                RefusalCode::AlreadyExists,
                "the resource is already managed",
            ));
        }
        let _ = self.managed.insert(k, entry);
        Ok(())
    }

    /// Forget a managed resource after it was removed.
    pub fn remove(&mut self, resource: &ResourceRef) -> Option<Managed> {
        let record = self.managed.remove(&key(resource))?;
        if let Some(left) = self
            .reservations
            .remove(&key(resource))
            .and_then(Reservation::left_behind)
        {
            let made = format!("{resource}#{}", record.created_by_request);
            let _ = self.left_behind.insert(made, left);
        }
        if resource.kind == crate::id::ResourceKind::Vm {
            let _ = self.vm_allocations.remove(&resource.id);
            let _ = self.unsettled_vms.remove(&resource.id);
            if let Some(id) = &record.backend_id {
                let _ = self.retiring_vms.remove(id);
            }
        }
        Some(record)
    }
}

/// [`Ownership`] kept in a JSON file the guard alone writes.
#[derive(Debug)]
pub struct OwnershipFile {
    path: PathBuf,
}

/// Keep the handle until the rename is durable. A failed save may remove
/// only the file created by this call, never another writer's replacement.
struct StagedRecord<'a> {
    path: &'a Path,
    file: fs::File,
}

impl StagedRecord<'_> {
    #[cfg(unix)]
    fn still_owned(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        matches!((self.file.metadata(), fs::symlink_metadata(self.path)),
            (Ok(a), Ok(b)) if a.dev() == b.dev() && a.ino() == b.ino() && b.nlink() == 1)
    }
}

impl Drop for StagedRecord<'_> {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.still_owned() {
            let _ = fs::remove_file(self.path);
        }
    }
}

impl OwnershipFile {
    /// The record at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Where the record lives.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read the record. Missing state requires operator recovery.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for an unreadable file and an
    /// [`std::io::ErrorKind::InvalidData`] error for one that does not parse;
    /// a damaged record is never treated as empty.
    pub fn load(&self) -> std::io::Result<Ownership> {
        match fs::read_to_string(&self.path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            Err(e) => Err(e),
        }
    }

    /// Write the record atomically: to a sibling file, synced, then renamed
    /// over the old one, so a crash leaves either the old or the new record.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of any step.
    pub fn save(&self, ownership: &Ownership) -> std::io::Result<()> {
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let text = serde_json::to_string_pretty(ownership)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut options = fs::OpenOptions::new();
        let _ = options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = options.mode(0o600);
        }
        let mut staged = StagedRecord {
            path: &tmp,
            file: options.open(&tmp)?,
        };
        {
            let file = &mut staged.file;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            #[cfg(unix)]
            if !staged.still_owned() {
                return Err(std::io::Error::other("ownership staging file changed"));
            }
        }
        fs::rename(&tmp, &self.path)?;
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::File::open(parent)?.sync_all()
    }
}
