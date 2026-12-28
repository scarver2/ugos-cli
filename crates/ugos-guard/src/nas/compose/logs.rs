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

use std::future::Future;
use std::time::Duration;

use tokio::time::{Instant, timeout, timeout_at};
use ugos_client::ops::dockerstream::{BACKLOG_PAUSE, LogStream};

use super::spec::ProjectTemplate;

/// Longest single message taken from the NAS. A longer one ends the read.
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Shortest environment value that is redacted. Shorter ones (`1`, `true`,
/// `8080`) are rarely secret and would blank out ordinary text.
pub const MIN_REDACTED_LEN: usize = 8;

/// What bounds one read, apart from the number of lines.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most text returned.
    pub returned: usize,
    /// How much of the end of the log is held while reading.
    pub held: usize,
    /// Most text taken from the NAS.
    pub taken: usize,
    /// Longest time from opening the log to the last piece.
    pub elapsed: Duration,
    /// A pause this long means the log so far has been sent.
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
    /// The next piece, or `None` at the end.
    fn next(&mut self) -> impl Future<Output = Result<Option<String>, String>> + Send;
}

impl LogSource for LogStream {
    async fn next(&mut self) -> Result<Option<String>, String> {
        self.next_text().await.map_err(|e| e.to_string())
    }
}

/// What a read returns. No `Debug`, so the text cannot reach a debug print.
pub(super) struct Log {
    /// The last lines, oldest first.
    pub lines: Vec<String>,
    /// Their size, counting a line break for each.
    pub bytes: usize,
    /// Whether the log held, or may have held, more than this.
    pub truncated: bool,
    /// Why reading stopped: `end`, `pause`, `byte_limit`, `time_limit` or
    /// `broken`. After the last three the newest lines may be missing.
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

/// Read the end of the log that `open` opens.
///
/// Fails, without saying why, only when nothing could be read at all.
pub(super) async fn read<S: LogSource>(
    open: impl Future<Output = Result<S, String>>,
    lines: u32,
    secrets: &[String],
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

fn finish(tail: &Tail, stopped: &'static str, count: usize, secrets: &[String], max: usize) -> Log {
    let complete = matches!(stopped, "end" | "pause");
    let mut text = tail.text.as_str();
    if !complete {
        // Stopped mid-stream: an unfinished line could be half a secret.
        text = &text[..text.rfind('\n').map_or(0, |end| end + 1)];
    }
    let mut truncated = tail.cut || !complete;
    let mut lines = Vec::new();
    let mut bytes = 0;
    for line in text.lines().rev() {
        if lines.len() == count {
            truncated = true;
            break;
        }
        let mut line = redact(clean(line), secrets);
        if bytes + line.len() + 1 > max {
            truncated = true;
            if !lines.is_empty() {
                break;
            }
            // The newest line alone is too long. Keep its end; it is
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

/// The environment values of `template` to take out of a log, longest first
/// so that one value inside another does not leave the rest standing.
pub(super) fn secrets(template: &ProjectTemplate) -> Vec<String> {
    let mut values: Vec<String> = template
        .services
        .values()
        .flat_map(|s| s.environment.values())
        .filter(|v| v.len() >= MIN_REDACTED_LEN)
        .map(|v| clean(v))
        .collect();
    values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    values.dedup();
    values
}

fn redact(mut line: String, secrets: &[String]) -> String {
    for secret in secrets {
        if line.contains(secret.as_str()) {
            line = line.replace(secret.as_str(), "[redacted]");
        }
    }
    line
}

#[cfg(test)]
mod tests;
