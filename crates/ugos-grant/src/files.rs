//! Files that hold a key or a grant.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};

/// Largest key or grant file read.
const MAX_SECRET_BYTES: u64 = 8 * 1024;

/// The Git working tree `path` would land in, if any.
///
/// Looks for a `.git` entry (a directory, or the file a worktree or
/// submodule has) beside the nearest existing ancestor of `path` and every
/// directory above it.
pub fn git_tree_of(path: &Path) -> Result<Option<PathBuf>> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut existing = absolute.as_path();
    while !existing.exists() {
        existing = existing
            .parent()
            .context("no existing directory above the path")?;
    }
    let canonical = existing.canonicalize()?;
    Ok(canonical
        .ancestors()
        .find(|dir| dir.join(".git").exists())
        .map(Path::to_path_buf))
}

/// Refuse a key or grant path inside a Git working tree, where one `git add`
/// would publish it.
pub fn refuse_in_git_tree(path: &Path) -> Result<()> {
    if let Some(tree) = git_tree_of(path)? {
        bail!(
            "{} is inside the Git working tree at {}; keys and grants are never kept in a \
             repository. Choose a path outside it.",
            path.display(),
            tree.display()
        );
    }
    Ok(())
}

/// Write `bytes` to a new file readable by its owner only. Never overwrites.
#[cfg(unix)]
pub fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {} (it must not exist yet)", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Write `bytes` to a new file readable by its owner only. Never overwrites.
#[cfg(not(unix))]
pub fn write_secret(path: &Path, _: &[u8]) -> Result<()> {
    bail!(
        "{}: this tool protects key and grant files with Unix permissions and runs only on \
         a Unix owner machine",
        path.display()
    )
}

/// Read a key or grant file, refusing one others can read.
pub fn read_secret(path: &Path) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(path)
            .with_context(|| format!("reading {}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            bail!(
                "{} is readable by others (mode {:o}); run `chmod 600` on it first",
                path.display(),
                mode & 0o777
            );
        }
    }
    read_limited(path, MAX_SECRET_BYTES)
}

/// Read at most `limit` bytes of text from `path`, refusing a longer file.
pub fn read_limited(path: &Path, limit: u64) -> Result<String> {
    let file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut text = String::new();
    let _ = file
        .take(limit + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("reading {}", path.display()))?;
    if text.len() as u64 > limit {
        bail!("{} is larger than {limit} bytes", path.display());
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ugos-grant-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    #[test]
    fn paths_inside_a_git_tree_are_refused() {
        let dir = scratch("git");
        fs::create_dir_all(dir.join("repo/.git")).unwrap();
        fs::create_dir_all(dir.join("repo/sub")).unwrap();
        assert!(refuse_in_git_tree(&dir.join("repo/key")).is_err());
        assert!(refuse_in_git_tree(&dir.join("repo/sub/deeper/key")).is_err());
        // A worktree has a `.git` file, not a directory.
        fs::create_dir_all(dir.join("wt")).unwrap();
        fs::write(dir.join("wt/.git"), "gitdir: elsewhere").unwrap();
        assert!(refuse_in_git_tree(&dir.join("wt/key")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn secrets_are_owner_only_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch("secret");
        let path = dir.join("k");
        write_secret(&path, b"x").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_secret(&path, b"y").is_err());
        assert_eq!(read_secret(&path).unwrap(), "x");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_secret(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_files_are_refused() {
        let dir = scratch("big");
        let path = dir.join("r.json");
        fs::write(&path, "x".repeat(100)).unwrap();
        assert!(read_limited(&path, 99).is_err());
        assert!(read_limited(&path, 100).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}
