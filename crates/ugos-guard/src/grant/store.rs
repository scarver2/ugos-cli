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

    fn load(&self) -> std::io::Result<Spent> {
        match fs::read_to_string(&self.path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Spent::default()),
            Err(e) => Err(e),
        }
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
    pub fn spend(&self, nonce: &str, keep_until: u64, now: u64) -> Result<(), Refusal> {
        let unusable = || {
            Refusal::new(
                RefusalCode::GrantRequired,
                "the nonce store could not be used, so no grant is accepted",
            )
        };
        let mut spent = self.load().map_err(|_| unusable())?;
        if spent.used.contains_key(nonce) {
            return Err(Refusal::new(
                RefusalCode::Replay,
                "the grant was already used",
            ));
        }
        spent.used.retain(|_, until| *until >= now);
        let _ = spent.used.insert(nonce.to_owned(), keep_until);
        let text = serde_json::to_string_pretty(&spent).map_err(|_| unusable())?;
        write_atomic(&self.path, text.as_bytes()).map_err(|_| unusable())
    }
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
    let mut options = fs::OpenOptions::new();
    let _ = options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let _ = options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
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
