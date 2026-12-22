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

/// Managed and protected resources.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ownership {
    /// Managed resources by reference.
    #[serde(deserialize_with = "crate::unique_map::deserialize")]
    pub managed: BTreeMap<String, Managed>,
    /// Resources no action may touch, whoever asks.
    pub protected: BTreeSet<ResourceRef>,
}

fn key(resource: &ResourceRef) -> String {
    resource.to_string()
}

impl Ownership {
    /// The record for `resource`, if managed.
    #[must_use]
    pub fn get(&self, resource: &ResourceRef) -> Option<&Managed> {
        self.managed.get(&key(resource))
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
        self.managed.remove(&key(resource))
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
