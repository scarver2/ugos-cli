//! Spent nonces and the operator's revocation list.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::refusal::{Refusal, RefusalCode};

/// Nonces no grant may use, and owner keys no grant may be signed with.
///
/// Written by the owner with `ugos-grant revoke` and installed by the operator.
/// The guard only reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocations {
    /// Key ids whose grants are refused, whatever they say.
    #[serde(default)]
    pub revoked_key_ids: BTreeSet<String>,
    /// Grant nonces refused.
    #[serde(default)]
    pub revoked_nonces: BTreeSet<String>,
}

impl Revocations {
    /// Read the list at `path`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error, including for a missing file: a configured list
    /// that is not there is not an empty list.
    pub fn load(path: &Path) -> std::io::Result<Self> {
        let text = fs::read_to_string(path)?;
        serde_json::from_str(&text)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    /// Write the list to `path` atomically.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of any step.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(path, text.as_bytes())
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Spent {
    /// Nonce to the time after which keeping it no longer matters, because
    /// the grant it came with is expired beyond any clock skew.
    used: BTreeMap<String, u64>,
    /// Monotone floor for snapshots observed under the guard lock.
    revocations: Revocations,
    /// Spends waiting for a matching verified intent, independent of TTL.
    pending: BTreeMap<String, String>,
}

/// The nonces already spent, kept in a JSON file in the guard's state
/// directory.
///
/// The file is read afresh for every grant, so a second guard process (for
/// example the next SSH forced command) sees what the first one spent. The
/// caller holds the state directory's lock for the whole request, so no two
/// processes spend at once.
#[derive(Debug)]
pub struct NonceStore {
    path: PathBuf,
}

impl NonceStore {
    /// The store at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Where the store lives.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Durable evidence of first use, independent of the ledger.
    #[must_use]
    pub fn marker_path(&self) -> PathBuf {
        let mut marker = self.path.as_os_str().to_owned();
        marker.push(".initialized");
        PathBuf::from(marker)
    }

    /// Independent provisioning record retained across nonce-file loss.
    #[must_use]
    pub fn provisioning_path(&self) -> PathBuf {
        let mut name = std::ffi::OsString::from("provisioned-");
        name.push(self.path.file_name().unwrap_or_default());
        self.path.with_file_name(name)
    }

    /// Create an empty ledger exactly once, under the operator's state lock.
    ///
    /// # Errors
    /// Fails if a ledger already exists or cannot be persisted.
    pub fn initialize(&self) -> std::io::Result<()> {
        self.initialize_with(Revocations::default())
    }

    /// Initialize with the operator's current revocation floor.
    ///
    /// # Errors
    /// Fails if the file exists or cannot be written and synced.
    pub fn initialize_with(&self, revocations: Revocations) -> std::io::Result<()> {
        let marker = self.marker_path();
        let record = self.provisioning_path();
        for path in [&record, &marker, &self.path] {
            match fs::symlink_metadata(path) {
                Ok(_) => return Err(std::io::ErrorKind::AlreadyExists.into()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        // The caller holds the state lock. Record provisioning before the
        // first-use marker and ledger so an interrupted init cannot look fresh.
        create_private_file(&record)?.sync_all()?;
        sync_parent(&self.path)?;
        create_private_file(&marker)?.sync_all()?;
        sync_parent(&self.path)?;
        let mut file = create_private_file(&self.path)?;
        file.write_all(&serde_json::to_vec(&Spent {
            revocations,
            ..Spent::default()
        })?)?;
        file.sync_all()?;
        sync_parent(&self.path)
    }

    fn load(&self) -> std::io::Result<Spent> {
        require_regular_file(&self.provisioning_path())?;
        self.load_marked()
    }

    fn load_marked(&self) -> std::io::Result<Spent> {
        require_regular_file(&self.marker_path())?;
        self.read_ledger()
    }

    fn read_ledger(&self) -> std::io::Result<Spent> {
        require_regular_file(&self.path)?;
        let text = fs::read_to_string(&self.path)?;
        serde_json::from_str(&text)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    /// Preserve evidence of an intact legacy store under the caller's state lock.
    ///
    /// # Errors
    /// Refuses missing or unreadable state and never creates a nonce ledger.
    pub fn migrate(&self) -> std::io::Result<()> {
        let _ = self.load_marked()?;
        let record = self.provisioning_path();
        match fs::symlink_metadata(&record) {
            Ok(_) => require_regular_file(&record)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                create_private_file(&record)?.sync_all()?;
            }
            Err(e) => return Err(e),
        }
        sync_parent(&record)
    }

    fn save(&self, spent: &Spent) -> std::io::Result<()> {
        require_regular_file(&self.provisioning_path())?;
        write_atomic(&self.path, &serde_json::to_vec_pretty(spent)?)
    }

    /// Require cumulative snapshots and remember the latest one durably.
    ///
    /// # Errors
    /// Refuses missing history, a regressing snapshot or a failed write.
    pub fn observe(&self, list: &Revocations) -> Result<(), Refusal> {
        let unusable = || super::refuse("the revocation history is unavailable or has regressed");
        let mut spent = self.load().map_err(|_| unusable())?;
        if !list
            .revoked_key_ids
            .is_superset(&spent.revocations.revoked_key_ids)
            || !list
                .revoked_nonces
                .is_superset(&spent.revocations.revoked_nonces)
        {
            return Err(unusable());
        }
        if &spent.revocations != list {
            spent.revocations.clone_from(list);
            self.save(&spent).map_err(|_| unusable())?;
        }
        Ok(())
    }

    /// Find spends without a matching intent in the verified chain. During
    /// serving, forget confirmed links only, never an outstanding spend.
    ///
    /// # Errors
    /// Fails on missing or damaged state or an unsuccessful checkpoint.
    pub fn unrecorded(
        &self,
        log: &crate::audit::AuditLog,
        checkpoint: bool,
    ) -> std::io::Result<BTreeMap<String, String>> {
        let mut spent = self.load()?;
        let count = spent.pending.len();
        retain_unrecorded(&mut spent.pending, log);
        if checkpoint && count != spent.pending.len() {
            self.save(&spent)?;
        }
        Ok(spent.pending)
    }

    /// Read surviving ledger entries for a failed audit report.
    ///
    /// # Errors
    /// Fails if the ledger itself is missing, damaged or unreadable.
    pub fn inspect_unrecorded(
        &self,
        log: &crate::audit::AuditLog,
    ) -> std::io::Result<BTreeMap<String, String>> {
        let mut spent = self.read_ledger()?;
        retain_unrecorded(&mut spent.pending, log);
        Ok(spent.pending)
    }

    /// Whether `nonce` has been spent.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for an unreadable or damaged store.
    pub fn is_spent(&self, nonce: &str) -> std::io::Result<bool> {
        Ok(self.load()?.used.contains_key(nonce))
    }

    /// Record `nonce` as spent until `keep_until`, dropping entries whose time
    /// has passed at `now`, and write the store to disk before returning.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::Replay`] for a nonce already spent, and
    /// with [`RefusalCode::GrantRequired`] when the store cannot be read or
    /// written. A damaged store is never treated as empty.
    pub fn spend(
        &self,
        nonce: &str,
        request_id: &str,
        keep_until: u64,
        now: u64,
    ) -> Result<(), Refusal> {
        let unusable = || {
            Refusal::new(
                RefusalCode::GrantRequired,
                "the nonce store could not be used, so no grant is accepted",
            )
        };
        let mut spent = self.load().map_err(|_| unusable())?;
        if spent.used.contains_key(nonce) || spent.pending.contains_key(nonce) {
            return Err(Refusal::new(
                RefusalCode::Replay,
                "the grant was already used",
            ));
        }
        spent.used.retain(|_, until| *until >= now);
        let _ = spent.used.insert(nonce.to_owned(), keep_until);
        let _ = spent
            .pending
            .insert(nonce.to_owned(), request_id.to_owned());
        self.save(&spent).map_err(|_| unusable())
    }
}

fn retain_unrecorded(pending: &mut BTreeMap<String, String>, log: &crate::audit::AuditLog) {
    if pending.is_empty() {
        return;
    }
    for receipt in log.receipts() {
        let entry = &receipt.entry;
        if entry.phase == crate::audit::Phase::Intent
            && let Some(used) = entry.grant.as_ref().and_then(|g| g.used.as_ref())
            && pending.get(&used.nonce) == Some(&entry.request_id)
        {
            let _ = pending.remove(&used.nonce);
        }
    }
}

fn require_regular_file(path: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let uid = fs::metadata(dir)?.uid();
        crate::state::check_owner_and_mode(path, &meta, uid)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
    }
    Ok(())
}

fn create_private_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    let _ = options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let _ = options.mode(0o600);
    }
    options.open(path)
}

/// Write `bytes` to a synced sibling file and rename it over `path`, so a
/// crash leaves the old content or the new, never half of either.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let mut suffix = [0_u8; 16];
    getrandom::fill(&mut suffix).map_err(|e| std::io::Error::other(e.to_string()))?;
    let tmp = path.with_file_name(format!(".ugos-{}.tmp", hex::encode(suffix)));
    let mut file = create_private_file(&tmp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    sync_parent(path)
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> std::io::Result<()> {
    // The rename is durable only once the directory entry is.
    match path.parent().filter(|d| !d.as_os_str().is_empty()) {
        Some(dir) => fs::File::open(dir)?.sync_all(),
        None => fs::File::open(".")?.sync_all(),
    }
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
const fn sync_parent(_: &Path) -> std::io::Result<()> {
    Ok(())
}
