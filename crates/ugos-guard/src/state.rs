//! The guard's state directory: ownership record, audit log and nonce stores.
//!
//! Everything the guard decides rests on these files, so it refuses to use
//! them unless they are plainly its own:
//!
//! - The directory path is made canonical once, when it is opened, and every
//!   file is addressed as a single name inside it. A name with a separator,
//!   `..` or anything else outside the [`CanonicalId`] rules is refused.
//! - On Unix each canonical ancestor must be controlled by root or the
//!   guard account. Shared writable ancestors must have the sticky bit.
//!   The open directory handle pins its identity across lock waits.
//! - The directory and each file must not be a symbolic link. A file is
//!   checked before it is used and again after every lock is taken.
//! - On Unix the directory and each file must belong to the account the
//!   guard runs as and must not be writable by group or others. The guard
//!   refuses to run as root, since root owns everything and the check would
//!   then prove nothing. On other platforms only the link check applies.
//! - [`StateDir::lock`] takes an exclusive lock on a lock file for as long as
//!   the returned [`StateLock`] lives. A guard process holds it for the whole
//!   of one request, so two requests never decide against the same ownership
//!   record at once, whether they come from one process or two.
//!
//! The checks are a second line. The first is that the directory belongs to
//! the guard's own account and nothing else can write to it.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::audit::AuditLog;
use crate::id::CanonicalId;
use crate::ownership::{Ownership, OwnershipFile};

#[cfg(unix)]
pub(crate) fn check_owner_and_mode(
    path: &Path,
    meta: &Metadata,
    uid: u32,
) -> Result<(), StateError> {
    use std::os::unix::fs::MetadataExt;
    if meta.uid() != uid {
        return Err(StateError::NotOwned(path.to_owned()));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(StateError::Writable(path.to_owned()));
    }
    Ok(())
}

/// The ownership record, inside the state directory.
pub const OWNERSHIP_FILE: &str = "ownership.json";
/// The audit log, inside the state directory.
pub const AUDIT_FILE: &str = "audit.jsonl";
/// The lock file, inside the state directory.
pub const LOCK_FILE: &str = "guard.lock";

/// Why the state directory was not used.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StateError {
    /// A file system call failed.
    #[error("state directory: {0}")]
    Io(#[from] io::Error),
    /// The path is a symbolic link.
    #[error("{0} is a symbolic link")]
    Symlink(PathBuf),
    /// The path is not of the expected type.
    #[error("{0} is not a {1}")]
    WrongType(PathBuf, &'static str),
    /// The path belongs to another account.
    #[error("{0} does not belong to the account the guard runs as")]
    NotOwned(PathBuf),
    /// Group or others may write the path.
    #[error("{0} is writable by group or others")]
    Writable(PathBuf),
    /// The guard runs as root.
    #[error("the guard must not run as root")]
    Root,
    /// The name is not a plain file name.
    #[error("{0:?} is not a plain state file name")]
    BadName(String),
    /// Another request holds the lock.
    #[error("another request holds the state lock")]
    Locked,
    /// A file changed between its check and its use.
    #[error("{0} changed while it was being opened")]
    Swapped(PathBuf),
}

/// An opened, checked state directory.
#[derive(Debug, Clone)]
pub struct StateDir {
    root: PathBuf,
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    directory: std::sync::Arc<File>,
}

/// The exclusive state lock. Dropping it releases the lock.
#[derive(Debug)]
pub struct StateLock {
    _file: File,
}

/// What a request needs from the state directory, loaded under the lock.
#[derive(Debug)]
pub struct Loaded {
    /// The lock; keep it for as long as the rest is in use.
    pub lock: StateLock,
    /// The ownership record as read.
    pub ownership: Ownership,
    /// Where to save it.
    pub ownership_file: OwnershipFile,
    /// The audit log, its chain verified.
    pub audit: AuditLog,
}

impl StateDir {
    /// Open the state directory at `path`, which must exist.
    ///
    /// # Errors
    ///
    /// Returns a [`StateError`] when the path is a link, not a directory, not
    /// the guard account's own, writable by others, or when the guard runs as
    /// root. Non-Unix systems lack the required file identity checks.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StateError> {
        if !cfg!(unix) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "persistent guard state requires Unix ownership and file identity checks",
            )
            .into());
        }
        let given = path.as_ref();
        let meta = fs::symlink_metadata(given)?;
        if meta.file_type().is_symlink() {
            return Err(StateError::Symlink(given.to_owned()));
        }
        let root = fs::canonicalize(given)?;
        let meta = fs::symlink_metadata(&root)?;
        if !meta.is_dir() {
            return Err(StateError::WrongType(root, "directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o022 != 0 {
                return Err(StateError::Writable(root));
            }
            check_ancestors(&root, meta.uid())?;
            let directory = std::sync::Arc::new(File::open(&root)?);
            if !same_file(&meta, &directory.metadata()?) {
                return Err(StateError::Swapped(root));
            }
            let uid = match current_uid(&root) {
                Ok(uid) => uid,
                Err(StateError::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied => {
                    return Err(StateError::NotOwned(root));
                }
                Err(e) => return Err(e),
            };
            if uid == 0 {
                return Err(StateError::Root);
            }
            let dir = Self {
                root,
                uid,
                directory,
            };
            dir.check_root()?;
            Ok(dir)
        }
        #[cfg(not(unix))]
        {
            Ok(Self { root })
        }
    }

    fn check_root(&self) -> Result<(), StateError> {
        let current = fs::symlink_metadata(&self.root)?;
        if !current.is_dir() {
            return Err(StateError::Swapped(self.root.clone()));
        }
        #[cfg(unix)]
        {
            check_ancestors(&self.root, self.uid)?;
            if !same_file(&current, &self.directory.metadata()?) {
                return Err(StateError::Swapped(self.root.clone()));
            }
        }
        self.check_meta(&self.root, &current)
    }

    /// The canonical directory path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The path of state file `name`, after checking the name and, if the
    /// file exists, the file. A missing file is fine; it is created later by
    /// its owner.
    ///
    /// # Errors
    ///
    /// Returns a [`StateError`] for a name that is not a plain file name or
    /// an existing file that fails a check.
    pub fn file(&self, name: &str) -> Result<PathBuf, StateError> {
        if CanonicalId::parse(name).is_err() {
            return Err(StateError::BadName(name.to_owned()));
        }
        self.check_root()?;
        let path = self.root.join(name);
        let _ = self.check_file(&path)?;
        Ok(path)
    }

    fn check_file(&self, path: &Path) -> Result<Option<Metadata>, StateError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if meta.file_type().is_symlink() {
            return Err(StateError::Symlink(path.to_owned()));
        }
        if !meta.is_file() {
            return Err(StateError::WrongType(path.to_owned(), "regular file"));
        }
        self.check_meta(path, &meta)?;
        Ok(Some(meta))
    }

    #[cfg(unix)]
    fn check_meta(&self, path: &Path, meta: &Metadata) -> Result<(), StateError> {
        check_owner_and_mode(path, meta, self.uid)
    }

    #[cfg(not(unix))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    fn check_meta(&self, _: &Path, _: &Metadata) -> Result<(), StateError> {
        Ok(())
    }

    /// Open (creating if need be) the lock file, checked like any state file,
    /// and make sure the handle is the file that was checked.
    fn open_lock_file(&self) -> Result<File, StateError> {
        let path = self.file(LOCK_FILE)?;
        let mut options = OpenOptions::new();
        let _ = options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = options.mode(0o600);
        }
        let file = options.open(&path)?;
        let Some(on_disk) = self.check_file(&path)? else {
            return Err(StateError::Swapped(path));
        };
        if !same_file(&file.metadata()?, &on_disk) {
            return Err(StateError::Swapped(path));
        }
        Ok(file)
    }

    fn checked_lock(&self, file: File) -> Result<StateLock, StateError> {
        let path = self.file(LOCK_FILE)?;
        if !same_file(&file.metadata()?, &self.required(&path)?) {
            return Err(StateError::Swapped(path));
        }
        Ok(StateLock { _file: file })
    }

    /// Take the exclusive lock, waiting for another holder to let go.
    ///
    /// # Errors
    ///
    /// Returns a [`StateError`] when the lock file fails a check or cannot be
    /// locked.
    pub fn lock(&self) -> Result<StateLock, StateError> {
        let file = self.open_lock_file()?;
        file.lock()?;
        self.checked_lock(file)
    }

    /// Take the exclusive lock if nobody holds it.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Locked`] when another request holds it, and
    /// another [`StateError`] when the lock file fails a check.
    pub fn try_lock(&self) -> Result<StateLock, StateError> {
        let file = self.open_lock_file()?;
        match file.try_lock() {
            Ok(()) => self.checked_lock(file),
            Err(fs::TryLockError::WouldBlock) => Err(StateError::Locked),
            Err(fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    /// Take the lock, waiting if need be, and load the ownership record and
    /// the audit log under it.
    ///
    /// # Errors
    ///
    /// Returns a [`StateError`] for a failed check, an unreadable or damaged
    /// record, or an audit chain that does not verify.
    pub fn load(&self) -> Result<Loaded, StateError> {
        let lock = self.lock()?;
        self.load_under(lock)
    }

    /// As [`StateDir::load`], but refuse at once when the lock is held.
    ///
    /// # Errors
    ///
    /// As [`StateDir::load`], and [`StateError::Locked`].
    pub fn try_load(&self) -> Result<Loaded, StateError> {
        let lock = self.try_lock()?;
        self.load_under(lock)
    }

    /// Initialize a fresh directory once, as a separate owner operation.
    /// Never run during a request or to recover lost state.
    ///
    /// # Errors
    ///
    /// Refuses existing data, including an interrupted initialization.
    pub fn initialize(&self) -> Result<(), StateError> {
        let _lock = self.lock()?;
        for entry in fs::read_dir(&self.root)? {
            if entry?.file_name() != LOCK_FILE {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "state directory is not empty",
                )
                .into());
            }
        }
        let audit = self.file(AUDIT_FILE)?;
        create_private(&audit)?;
        OwnershipFile::new(self.file(OWNERSHIP_FILE)?).save(&Ownership::default())?;
        Ok(())
    }

    fn required(&self, path: &Path) -> Result<Metadata, StateError> {
        self.check_file(path)?.ok_or_else(|| {
            StateError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("required state missing: {}", path.display()),
            ))
        })
    }

    fn load_under(&self, lock: StateLock) -> Result<Loaded, StateError> {
        let record_path = self.file(OWNERSHIP_FILE)?;
        let audit_path = self.file(AUDIT_FILE)?;
        let record_meta = self.required(&record_path)?;
        let audit_meta = self.required(&audit_path)?;
        let ownership_file = OwnershipFile::new(&record_path);
        let ownership = ownership_file.load()?;
        let audit = AuditLog::open(&audit_path)?;
        self.check_root()?;
        for (path, original) in [(record_path, record_meta), (audit_path, audit_meta)] {
            if !same_file(&original, &self.required(&path)?) {
                return Err(StateError::Swapped(path));
            }
        }
        Ok(Loaded {
            lock,
            ownership,
            ownership_file,
            audit,
        })
    }
}

/// Create a new empty file readable by its owner alone.
/// The audit log appends to an existing file and keeps its mode, so this is
/// what keeps it private whatever the process umask.
fn create_private(path: &Path) -> Result<(), StateError> {
    let mut options = OpenOptions::new();
    let _ = options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = options.mode(0o600);
    }
    options.open(path)?.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
const fn same_file(_: &Metadata, _: &Metadata) -> bool {
    true
}

/// A writable non-sticky parent lets another account replace the path
/// between checks. Only the guard account and root may own an ancestor.
#[cfg(unix)]
fn check_ancestors(root: &Path, uid: u32) -> Result<(), StateError> {
    use std::os::unix::fs::MetadataExt;
    for path in root.ancestors().skip(1) {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() {
            return Err(StateError::Swapped(path.to_owned()));
        }
        if meta.uid() != 0 && meta.uid() != uid {
            return Err(StateError::NotOwned(path.to_owned()));
        }
        if meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0 {
            return Err(StateError::Writable(path.to_owned()));
        }
    }
    Ok(())
}

/// The uid the guard runs as, learnt without `unsafe` or a new dependency:
/// a file the process creates belongs to its effective uid. The probe goes
/// into `dir` itself, which, once group and others are known not to be able
/// to write it, only its owner (or root) can do. It is removed at once.
#[cfg(unix)]
fn current_uid(dir: &Path) -> Result<u32, StateError> {
    use std::os::unix::fs::MetadataExt;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let probe = dir.join(format!(".uid-probe-{}-{nanos}", std::process::id()));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)?;
    let uid = file.metadata().map(|m| m.uid());
    drop(file);
    let removed = fs::remove_file(&probe);
    let uid = uid?;
    removed?;
    Ok(uid)
}
