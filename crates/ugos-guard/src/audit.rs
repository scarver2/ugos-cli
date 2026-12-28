//! Hash-chained audit receipts.
//!
//! Every decision, allowed or refused, becomes one receipt. Each receipt
//! carries the SHA-256 of the one before it, so removing or editing a line
//! breaks every hash after it and [`verify_chain`] reports where. This makes
//! tampering evident, not impossible: whoever can rewrite the whole file can
//! rewrite the whole chain, which is why the file belongs to the guard's own
//! account and the latest hash is worth copying somewhere the guard cannot
//! write.
//!
//! An allowed action writes two receipts: an `intent` before the NAS is
//! touched and an `outcome` after. An intent without an outcome means the
//! guard stopped in between; [`AuditLog::unfinished`] lists those so the
//! state can be reconciled before anything else runs.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::action::Action;
use crate::refusal::Refusal;

/// The hash a chain starts from.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Which step of a request a receipt records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Refused before anything was attempted.
    Refused,
    /// Allowed; the NAS is about to be asked.
    Intent,
    /// The NAS answered, successfully or not.
    Outcome,
}

/// What a receipt says about a log read: which service, and how much came
/// back. It has no field for the text, which is never recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogRead {
    /// The service asked for.
    pub service: String,
    /// Lines returned. Absent until something was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<u64>,
    /// Bytes returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// Whether text was dropped or left unread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    /// Whether the log ended and all of it was returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complete: Option<bool>,
}

impl LogRead {
    /// The read `op` asks for, if it is one, with nothing returned yet.
    #[must_use]
    pub fn asked(op: &Action) -> Option<Self> {
        let Action::ComposeLogs(params) = op else {
            return None;
        };
        Some(Self {
            service: params.service.to_string(),
            lines: None,
            bytes: None,
            truncated: None,
            complete: None,
        })
    }

    /// The same read with the counts of its `result`, and nothing else of it.
    #[must_use]
    pub fn returned(self, result: &serde_json::Value) -> Self {
        Self {
            lines: result["lines"].as_u64(),
            bytes: result["bytes"].as_u64(),
            truncated: result["truncated"].as_bool(),
            complete: result["complete"].as_bool(),
            ..self
        }
    }
}

/// What a receipt says, before it is chained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Seconds since the Unix epoch.
    pub at: u64,
    /// The request id, or `-` when the request did not parse far enough.
    pub request_id: String,
    /// The principal, or `-` when the identity did not resolve.
    pub principal: String,
    /// The action's wire name, or `-`.
    pub action: String,
    /// The resource as `kind:id`, or `-`.
    pub resource: String,
    /// The step recorded.
    pub phase: Phase,
    /// Whether the step succeeded. Always false for [`Phase::Refused`].
    pub ok: bool,
    /// Candidate volume names for manual cleanup after a Compose removal.
    /// An intent alone never proves the project was removed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cleanup_volumes: Vec<String>,
    /// For `compose.logs`: the service and the counts, never the text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_read: Option<LogRead>,
    /// The refusal, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<Refusal>,
    /// The owner grant decision, when the request needed one. Left out of
    /// the JSON when absent, so receipts without one hash as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<crate::grant::GrantRecord>,
}

/// A chained receipt, one JSON line in the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// Position in the chain, from 1.
    pub seq: u64,
    /// The content.
    #[serde(flatten)]
    pub entry: Entry,
    /// Hash of the previous receipt, or [`GENESIS`].
    pub prev: String,
    /// SHA-256 over `seq`, the entry and `prev`.
    pub hash: String,
}

fn digest(seq: u64, entry: &Entry, prev: &str) -> String {
    // serde_json writes struct fields in declaration order, so this is stable.
    let body = serde_json::to_string(entry).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(seq.to_be_bytes());
    h.update(body.as_bytes());
    h.update(prev.as_bytes());
    hex::encode(h.finalize())
}

/// Why a chain did not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("audit chain broken at receipt {seq}: {reason}")]
pub struct ChainError {
    /// The first receipt that does not fit.
    pub seq: u64,
    /// What is wrong with it.
    pub reason: String,
}

/// Check that `receipts` form an unbroken chain from [`GENESIS`].
///
/// # Errors
///
/// Returns the first receipt whose sequence, previous hash or own hash is wrong.
pub fn verify_chain(receipts: &[Receipt]) -> Result<(), ChainError> {
    let mut prev = GENESIS.to_owned();
    for (i, r) in receipts.iter().enumerate() {
        let want_seq = i as u64 + 1;
        let fail = |reason: &str| ChainError {
            seq: r.seq,
            reason: reason.to_owned(),
        };
        if r.seq != want_seq {
            return Err(fail("sequence number out of order"));
        }
        if r.prev != prev {
            return Err(fail("previous hash does not match"));
        }
        if digest(r.seq, &r.entry, &r.prev) != r.hash {
            return Err(fail("content does not match its hash"));
        }
        prev.clone_from(&r.hash);
    }
    Ok(())
}

/// Read every receipt of a log file.
///
/// # Errors
///
/// Returns an I/O error, or [`std::io::ErrorKind::InvalidData`] for a line
/// that is not a receipt.
pub fn read_log(path: &Path) -> std::io::Result<Vec<Receipt>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    if file.metadata()?.len() != 0 {
        use std::io::{Read, Seek, SeekFrom};
        let mut end = &file;
        let _ = end.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        end.read_exact(&mut last)?;
        if last[0] != b'\n' {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "incomplete audit line",
            ));
        }
        end.rewind()?;
    }
    BufReader::new(file)
        .lines()
        .filter(|l| l.as_ref().map_or(true, |l| !l.trim().is_empty()))
        .map(|line| {
            serde_json::from_str(&line?)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        })
        .collect()
}

/// An append-only receipt chain, in memory or in a file.
#[derive(Debug)]
pub struct AuditLog {
    path: Option<PathBuf>,
    receipts: Vec<Receipt>,
    write_failed: bool,
}

impl AuditLog {
    /// A chain kept only in memory, for tests.
    #[must_use]
    pub const fn in_memory() -> Self {
        Self {
            write_failed: false,
            path: None,
            receipts: Vec::new(),
        }
    }

    /// Open the chain at `path`, verifying what is already there.
    ///
    /// # Errors
    ///
    /// Returns an I/O error, or [`std::io::ErrorKind::InvalidData`] when the
    /// existing chain does not verify. A broken chain is never extended.
    pub fn open(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let receipts = read_log(&path)?;
        verify_chain(&receipts)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        Ok(Self {
            write_failed: false,
            path: Some(path),
            receipts,
        })
    }

    /// Chain `entry` and write it. The line is synced before this returns.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of the write; the receipt is then not kept.
    pub fn append(&mut self, entry: Entry) -> std::io::Result<Receipt> {
        let seq = self.receipts.len() as u64 + 1;
        let prev = self
            .receipts
            .last()
            .map_or_else(|| GENESIS.to_owned(), |r| r.hash.clone());
        let hash = digest(seq, &entry, &prev);
        let receipt = Receipt {
            seq,
            entry,
            prev,
            hash,
        };
        if self.write_failed {
            return Err(std::io::Error::other(
                "audit write failed; verify the log before reopening",
            ));
        }
        if let Some(path) = &self.path {
            self.write_failed = true;
            let mut line = serde_json::to_string(&receipt)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            line.push('\n');
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            file.write_all(line.as_bytes())?;
            file.sync_all()?;
            self.write_failed = false;
        }
        self.receipts.push(receipt.clone());
        Ok(receipt)
    }

    /// Every receipt so far.
    #[must_use]
    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }

    /// Whether `request_id` appears in any receipt.
    #[must_use]
    pub fn seen(&self, request_id: &str) -> bool {
        self.receipts
            .iter()
            .any(|r| r.entry.request_id == request_id)
    }

    /// Intents with no outcome after them: requests interrupted in flight.
    #[must_use]
    pub fn unfinished(&self) -> Vec<&Receipt> {
        let finished: BTreeSet<&str> = self
            .receipts
            .iter()
            .filter(|r| r.entry.phase == Phase::Outcome)
            .map(|r| r.entry.request_id.as_str())
            .collect();
        self.receipts
            .iter()
            .filter(|r| {
                r.entry.phase == Phase::Intent && !finished.contains(r.entry.request_id.as_str())
            })
            .collect()
    }
}
