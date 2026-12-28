//! Reading a bounded piece of a container's log.
//!
//! UGOS has two calls for a container log and neither takes a limit.
//! `ShowContainerLogs` answers with the whole log in one body.
//! `ShowContainerLogsFollow` sends the log from its beginning in pieces and
//! then keeps following. The guard uses the second, because it can stop
//! reading: every limit in [`Limits`] is applied as the pieces arrive, only
//! the end of what arrived is kept, and the connection is dropped after.
//!
//! The text is untrusted. It leaves here as lines without control
//! characters, and nothing here puts any of it into an error.

use std::collections::BTreeSet;
use std::future::Future;
use std::time::Duration;

use tokio::time::{Instant, timeout, timeout_at};
use ugos_client::ops::dockerstream::{BACKLOG_PAUSE, LogStream};

use super::spec::ProjectTemplate;
use crate::refusal::{Refusal, RefusalCode};

/// Longest single message taken from the NAS. A longer one ends the read.
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Shortest environment value that is redacted. Shorter ones (`1`, `true`,
/// `8080`) are rarely secret and would blank out ordinary text.
pub const MIN_REDACTED_LEN: usize = 8;

/// Most different values redacted. Every one is searched for in all of the
/// text that is held, so this bounds the work of a read.
pub const MAX_REDACTED_VALUES: usize = 256;

/// What bounds one read, apart from the number of lines.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most text returned.
    pub returned: usize,
    /// How much of the end of what was read is held.
    pub held: usize,
    /// Most text taken from the NAS.
    pub taken: usize,
    /// Longest time from opening the log to the last piece.
    pub elapsed: Duration,
    /// A pause this long ends the read. It does not prove the log ended.
    pub pause: Duration,
}

/// The limits every request gets.
pub const LIMITS: Limits = Limits {
    returned: 64 * 1024,
    held: 256 * 1024,
    taken: 4 * 1024 * 1024,
    elapsed: Duration::from_secs(5),
    pause: BACKLOG_PAUSE,
};

/// A log that arrives in pieces, which may end in the middle of a line.
pub trait LogSource {
    /// The next piece, or `None` only when the log has provably ended.
    fn next(&mut self) -> impl Future<Output = Result<Option<String>, String>> + Send;
}

impl LogSource for LogStream {
    async fn next(&mut self) -> Result<Option<String>, String> {
        self.next_text().await.map_err(|e| e.to_string())
    }
}

/// What a read returns. No `Debug`, so the text cannot reach a debug print.
pub(super) struct Log {
    /// The last lines of what was read, oldest first.
    pub lines: Vec<String>,
    /// Their size, counting a line break for each.
    pub bytes: usize,
    /// Whether text was dropped or the read was cut short. False means only
    /// that no loss is known; see `complete`.
    pub truncated: bool,
    /// Whether the log ended and nothing of it was dropped.
    pub complete: bool,
    /// Why reading stopped: `end`, `pause`, `byte_limit`, `time_limit` or
    /// `broken`. Newer lines may exist after all of them but `end`.
    pub stopped: &'static str,
}

/// The end of a text that arrives in pieces.
#[derive(Default)]
struct Tail {
    text: String,
    /// Something was dropped.
    cut: bool,
    /// What comes next belongs to a line whose start was dropped.
    skipping: bool,
}

impl Tail {
    fn push(&mut self, mut piece: &str, held: usize) {
        if self.skipping {
            let Some(end) = piece.find('\n') else {
                return;
            };
            piece = &piece[end + 1..];
            self.skipping = false;
        }
        self.text.push_str(piece);
        if self.text.len() > 2 * held {
            self.cut = true;
            let mut from = self.text.len() - held;
            while !self.text.is_char_boundary(from) {
                from += 1;
            }
            // Keep whole lines only: the rest of a cut line could be the rest
            // of a secret, which redaction would no longer recognise.
            if let Some(end) = self.text[from..].find('\n') {
                let _ = self.text.drain(..=from + end);
            } else {
                self.text.clear();
                self.skipping = true;
            }
        }
    }
}

/// Read the log that `open` opens, and keep the end of what was read.
///
/// Fails, without saying why, only when nothing could be read at all.
pub(super) async fn read<S: LogSource>(
    open: impl Future<Output = Result<S, String>>,
    lines: u32,
    secrets: &[Secret],
    limits: &Limits,
) -> Result<Log, ()> {
    let deadline = Instant::now() + limits.elapsed;
    let mut source = timeout_at(deadline, open)
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let mut tail = Tail::default();
    let mut taken = 0;
    let stopped = loop {
        if taken >= limits.taken {
            break "byte_limit";
        }
        // Checked here too, because a source that always has a piece ready
        // never lets a timeout fire.
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break "time_limit";
        }
        match timeout(left.min(limits.pause), source.next()).await {
            Ok(Ok(Some(piece))) => {
                taken += piece.len();
                tail.push(&piece, limits.held);
            }
            Ok(Ok(None)) => break "end",
            Ok(Err(_)) if taken == 0 => return Err(()),
            Ok(Err(_)) => break "broken",
            Err(_) if left < limits.pause => break "time_limit",
            Err(_) => break "pause",
        }
    };
    Ok(finish(
        &tail,
        stopped,
        usize::try_from(lines).unwrap_or(usize::MAX),
        secrets,
        limits.returned,
    ))
}

fn finish(tail: &Tail, stopped: &'static str, count: usize, secrets: &[Secret], max: usize) -> Log {
    // Nothing in the stream says that a line without a line break is whole,
    // and part of a line could be part of a secret.
    let whole = tail.text.rfind('\n').map_or(0, |end| end + 1);
    let text = &tail.text[..whole];
    let mut truncated = tail.cut || whole < tail.text.len() || !matches!(stopped, "end" | "pause");
    let mut lines = Vec::new();
    let mut bytes = 0;
    for line in text.lines().rev() {
        if lines.len() == count {
            truncated = true;
            break;
        }
        let mut line = redact(&clean(line), secrets);
        if bytes + line.len() + 1 > max {
            truncated = true;
            if !lines.is_empty() {
                break;
            }
            // The last line alone is too long. Keep its end; it is
            // already redacted, so the cut cannot expose anything.
            let mut from = line.len() + 1 - max;
            while !line.is_char_boundary(from) {
                from += 1;
            }
            line = line.split_off(from);
        }
        bytes += line.len() + 1;
        lines.push(line);
    }
    lines.reverse();
    Log {
        lines,
        bytes,
        truncated,
        complete: stopped == "end" && !truncated,
        stopped,
    }
}

/// Characters that act on a terminal or reorder the text around them.
const fn is_unsafe(c: char) -> bool {
    c != '\t'
        && (c.is_control()
            || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

/// One line as plain text. Complete colour and cursor codes are taken out;
/// every other character of [`is_unsafe`] becomes U+FFFD, so no escape
/// character is ever left and text cannot be hidden behind a broken code.
fn clean(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}'
            && let rest = chars.as_str()
            && let Some(len) = code_len(rest)
        {
            chars = rest[len..].chars();
        } else {
            out.push(if is_unsafe(c) { '\u{fffd}' } else { c });
        }
    }
    out
}

/// The length of the control sequence (`[`, parameters, final character)
/// that `rest` starts with, if it is a complete one.
fn code_len(rest: &str) -> Option<usize> {
    let body = rest.strip_prefix('[')?;
    let end = body.find(|c| !matches!(c, ' '..='?'))?;
    matches!(body.as_bytes()[end], b'@'..=b'~').then_some(end + 2)
}

/// The environment values of `template` to take out of a log.
///
/// # Errors
///
/// Refuses, without naming it, a value that [`clean`] would change. The most
/// important case is one with a line break: lines are searched one by one,
/// and part of such a value could be shown. Refuses more than
/// [`MAX_REDACTED_VALUES`] different values.
pub(super) fn secrets(template: &ProjectTemplate) -> Result<Vec<Secret>, Refusal> {
    let refuse = |why| Err(Refusal::new(RefusalCode::BackendError, why));
    let values: BTreeSet<&str> = template
        .services
        .values()
        .flat_map(|s| s.environment.values())
        .map(String::as_str)
        .filter(|v| v.len() >= MIN_REDACTED_LEN)
        .collect();
    if values.len() > MAX_REDACTED_VALUES {
        return refuse(
            "logs are not available: the project's template has more environment values than the guard can redact",
        );
    }
    if values.iter().any(|v| clean(v) != *v) {
        return refuse(
            "logs are not available: the project's template has an environment value the guard cannot reliably redact",
        );
    }
    Ok(values.into_iter().map(Secret::new).collect())
}

/// A value to redact, prepared for a search that reads each byte of the text
/// once, however often and however densely the value occurs (Knuth, Morris
/// and Pratt). No `Debug`, so the value cannot reach a debug print.
pub(super) struct Secret {
    value: Vec<u8>,
    /// For every prefix of `value`, the length of the longest shorter prefix
    /// that it also ends with.
    borders: Vec<usize>,
}

impl Secret {
    /// `value` must not be empty.
    fn new(value: &str) -> Self {
        let value = value.as_bytes().to_vec();
        let mut borders = vec![0; value.len()];
        let mut matched = 0;
        for at in 1..value.len() {
            while matched > 0 && value[at] != value[matched] {
                matched = borders[matched - 1];
            }
            if value[at] == value[matched] {
                matched += 1;
            }
            borders[at] = matched;
        }
        Self { value, borders }
    }

    /// Call `found` with the end of every match in `text`, also of matches
    /// that overlap.
    fn search(&self, text: &str, mut found: impl FnMut(usize)) {
        let mut matched = 0;
        for (at, byte) in text.bytes().enumerate() {
            while matched > 0 && (matched == self.value.len() || byte != self.value[matched]) {
                matched = self.borders[matched - 1];
            }
            if byte == self.value[matched] {
                matched += 1;
            }
            if matched == self.value.len() {
                found(at + 1);
            }
        }
    }
}

/// Replace every match of every secret. Matches that overlap or touch, of one
/// secret or of several, are replaced as one, so no part of any is left.
///
/// Takes time in proportion to the text times the number of secrets, and
/// memory in proportion to the text, whatever the number of matches.
fn redact(line: &str, secrets: &[Secret]) -> String {
    // For every end of a match, the length of the longest match ending there.
    let mut longest: Vec<usize> = Vec::new();
    for secret in secrets {
        secret.search(line, |end| {
            if longest.is_empty() {
                longest.resize(line.len() + 1, 0);
            }
            longest[end] = longest[end].max(secret.value.len());
        });
    }
    // From the last to the first, so that a match is joined to all that reach
    // into it before its start is final.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (end, len) in longest.into_iter().enumerate().rev().filter(|m| m.1 > 0) {
        match ranges.last_mut() {
            Some((start, _)) if end >= *start => *start = (*start).min(end - len),
            _ => ranges.push((end - len, end)),
        }
    }
    let mut out = String::with_capacity(line.len());
    let mut done = 0;
    for (start, end) in ranges.into_iter().rev() {
        out.push_str(&line[done..start]);
        out.push_str("[redacted]");
        done = end;
    }
    out.push_str(&line[done..]);
    out
}

#[cfg(test)]
mod tests;
