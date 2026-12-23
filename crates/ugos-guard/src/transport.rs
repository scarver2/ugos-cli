//! Carry one request to the guard and its answer back.
//!
//! The front ends reach the guard by starting a command the operator chose,
//! typically `ssh guard-host`, writing the request to its stdin and reading
//! the response from its stdout. The SSH server then runs the guard as a
//! forced command, which is where the caller's identity comes from.
//!
//! No shell is involved. The configured command is split on whitespace into
//! a program and its arguments; nothing the caller typed is ever placed on
//! that command line. The request travels on stdin only.

use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::client;
use crate::executor::{Outcome, Response};
use crate::request::{Request, SCHEMA_VERSION};

/// The environment variable naming the transport command.
pub const COMMAND_ENV: &str = "UGOS_GUARD_COMMAND";
/// The environment variable with the timeout in seconds.
pub const TIMEOUT_ENV: &str = "UGOS_GUARD_TIMEOUT";
/// How long a request may take when nothing else is configured.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// Largest response read back. A real one is a few kilobytes.
pub const MAX_RESPONSE: u64 = 1024 * 1024;
/// How much of the transport's stderr is kept for an error message.
const MAX_STDERR: u64 = 4096;

/// Prefixes of the variables that hold NAS credentials for the unguarded
/// commands (`UGOS_PASSWORD`, `UGOS_OTP_SECRET_2`, ...). They are removed
/// from the transport's environment, so the guarded path never passes them
/// on even when the user's shell has them set.
const CREDENTIAL_ENV: &[&str] = &["UGOS_PASSWORD", "UGOS_OTP"];

/// Why a request did not come back with a response.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// No transport command is configured.
    #[error("no guard transport is configured; set {COMMAND_ENV}")]
    NotConfigured,
    /// The configured timeout is not a whole number of seconds above zero.
    #[error("{TIMEOUT_ENV} must be a whole number of seconds above zero")]
    BadTimeout,
    /// The command could not be started, typically because it does not exist.
    #[error("could not start the guard transport `{program}`: {source}")]
    Spawn {
        /// The program that was tried.
        program: String,
        /// The operating system's error.
        source: std::io::Error,
    },
    /// Reading or writing the transport's streams failed.
    #[error("guard transport I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// The guard did not answer in time. The transport was killed.
    #[error("the guard did not answer within {0:?}")]
    Timeout(Duration),
    /// The answer was larger than [`MAX_RESPONSE`].
    #[error("the guard's answer is larger than {MAX_RESPONSE} bytes")]
    TooLarge,
    /// The answer is not a response.
    #[error("the guard transport did not return a response ({status}): {detail}")]
    NotJson {
        /// The transport's exit status, as text.
        status: String,
        /// What the parser said, followed by the start of stderr.
        detail: String,
    },
    /// The answer is a response, but to some other request or schema.
    #[error("the guard answered with {0}")]
    Mismatch(String),
}

/// The command that reaches the guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardCommand {
    /// The program, such as `ssh`.
    pub program: String,
    /// Its arguments, such as `["guard-host"]`.
    pub args: Vec<String>,
    /// How long one request may take, start to finish.
    pub timeout: Duration,
}

impl GuardCommand {
    /// Split `spec` on whitespace into program and arguments.
    ///
    /// There is no quoting. A transport that needs spaces in an argument
    /// belongs in a small wrapper script that this then names.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotConfigured`] for a blank `spec`.
    pub fn parse(spec: &str, timeout: Duration) -> Result<Self, TransportError> {
        let mut words = spec.split_whitespace().map(str::to_owned);
        let program = words.next().ok_or(TransportError::NotConfigured)?;
        Ok(Self {
            program,
            args: words.collect(),
            timeout,
        })
    }

    /// Parse a timeout given in seconds.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::BadTimeout`] for anything but a whole
    /// number above zero.
    pub fn parse_timeout(seconds: &str) -> Result<Duration, TransportError> {
        match seconds.trim().parse::<u64>() {
            Ok(n) if n > 0 => Ok(Duration::from_secs(n)),
            _ => Err(TransportError::BadTimeout),
        }
    }

    /// The command from [`COMMAND_ENV`] and [`TIMEOUT_ENV`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotConfigured`] when [`COMMAND_ENV`] is unset
    /// or blank, and [`TransportError::BadTimeout`] for a malformed timeout.
    pub fn from_env() -> Result<Self, TransportError> {
        let spec = std::env::var(COMMAND_ENV).unwrap_or_default();
        let timeout = match std::env::var(TIMEOUT_ENV) {
            Ok(raw) if !raw.trim().is_empty() => Self::parse_timeout(&raw)?,
            _ => DEFAULT_TIMEOUT,
        };
        Self::parse(&spec, timeout)
    }

    /// Send `request` and wait for the response.
    ///
    /// A refusal is a response, not an error: it comes back as `Ok` with
    /// [`Outcome::Refused`]. An error here means the guard's decision is
    /// unknown.
    ///
    /// # Errors
    ///
    /// Returns a [`TransportError`] when the command cannot be started, does
    /// not answer in time, or answers with something other than a response
    /// to this request.
    pub async fn send(&self, request: &Request) -> Result<Response, TransportError> {
        let mut line = client::to_json(request).map_err(|e| TransportError::NotJson {
            status: "not started".into(),
            detail: e.to_string(),
        })?;
        line.push('\n');

        let mut command = Command::new(&self.program);
        let _ = command
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (name, _) in std::env::vars_os() {
            let text = name.to_string_lossy();
            if CREDENTIAL_ENV.iter().any(|p| text.starts_with(p)) {
                let _ = command.env_remove(&name);
            }
        }
        let mut child = command.spawn().map_err(|source| TransportError::Spawn {
            program: self.program.clone(),
            source,
        })?;

        let mut stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let exchange = async {
            let write = async {
                if let Some(mut pipe) = stdin.take() {
                    // A transport that exits without reading has its say in
                    // its output; a broken pipe here is not the error to show.
                    match pipe.write_all(line.as_bytes()).await {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                        Err(e) => return Err(e),
                    }
                    drop(pipe);
                }
                Ok::<(), std::io::Error>(())
            };
            let read_out = async {
                let mut buf = Vec::new();
                if let Some(pipe) = stdout {
                    let _ = pipe.take(MAX_RESPONSE + 1).read_to_end(&mut buf).await?;
                }
                Ok::<Vec<u8>, std::io::Error>(buf)
            };
            let read_err = async {
                let mut buf = Vec::new();
                if let Some(mut pipe) = stderr {
                    let _ = (&mut pipe).take(MAX_STDERR).read_to_end(&mut buf).await?;
                    let _ = tokio::io::copy(&mut pipe, &mut tokio::io::sink()).await?;
                }
                Ok::<Vec<u8>, std::io::Error>(buf)
            };
            let ((), out, err) = tokio::try_join!(write, read_out, read_err)?;
            let status = child.wait().await?;
            Ok::<_, std::io::Error>((status, out, err))
        };
        let (status, out, err) = tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| TransportError::Timeout(self.timeout))??;

        if out.len() as u64 > MAX_RESPONSE {
            return Err(TransportError::TooLarge);
        }
        let status = status
            .code()
            .map_or_else(|| "killed by a signal".to_owned(), |c| format!("exit {c}"));
        let text = String::from_utf8_lossy(&out);
        let response = client::parse_response(&text).map_err(|e| {
            let stderr = String::from_utf8_lossy(&err);
            let first = stderr.lines().next().unwrap_or("").trim();
            TransportError::NotJson {
                status: status.clone(),
                detail: if first.is_empty() {
                    e.to_string()
                } else {
                    format!("{e}; stderr: {first}")
                },
            }
        })?;
        check_answer(request, &response)?;
        Ok(response)
    }
}

/// Check that `response` answers `request`.
///
/// A response with request id `-` is a refusal of a request the guard could
/// not read at all; it is accepted only as such.
///
/// # Errors
///
/// Returns [`TransportError::Mismatch`] for a different schema version or a
/// different request id.
pub fn check_answer(request: &Request, response: &Response) -> Result<(), TransportError> {
    if response.schema != SCHEMA_VERSION {
        return Err(TransportError::Mismatch(format!(
            "schema version {}",
            response.schema
        )));
    }
    if matches!(response.outcome, Outcome::Ok { .. })
        && response
            .receipt
            .as_deref()
            .is_none_or(|hash| hash.trim().is_empty())
    {
        return Err(TransportError::Mismatch(
            "success without an outcome receipt; reconcile before retrying".into(),
        ));
    }
    let unreadable =
        response.request_id == "-" && matches!(response.outcome, Outcome::Refused { .. });
    if response.request_id != request.request_id.as_str() && !unreadable {
        return Err(TransportError::Mismatch(
            "a response to a different request".into(),
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::future::Future;

    use super::*;
    use crate::action::Action;
    use crate::client::Operation;
    use crate::id::{CanonicalId, ResourceKind};
    use crate::refusal::RefusalCode;

    fn request() -> Request {
        Operation::on(ResourceKind::Vm, "dev-1", Action::VmStart)
            .unwrap()
            .into_request_with_id(CanonicalId::parse("req-1").unwrap(), None)
            .unwrap()
    }

    fn sh(script: &str, timeout: Duration) -> GuardCommand {
        GuardCommand {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
            timeout,
        }
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    const REFUSED: &str = r#"{"schema":1,"request_id":"req-1","status":"refused","refusal":{"code":"unmanaged","message":"the resource is not managed by this guard"},"receipt":"h1"}"#;

    #[test]
    fn the_command_is_split_without_a_shell() {
        let c = GuardCommand::parse("  ssh  -T guard-host ", DEFAULT_TIMEOUT).unwrap();
        assert_eq!(c.program, "ssh");
        assert_eq!(c.args, ["-T", "guard-host"]);
        assert!(matches!(
            GuardCommand::parse("   ", DEFAULT_TIMEOUT),
            Err(TransportError::NotConfigured)
        ));
        assert_eq!(
            GuardCommand::parse_timeout("5").unwrap(),
            Duration::from_secs(5)
        );
        for bad in ["0", "-1", "x", "1.5"] {
            assert!(GuardCommand::parse_timeout(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_request_goes_on_stdin_and_a_refusal_comes_back_as_a_response() {
        // The script checks it got exactly the request, then answers.
        let script = format!(
            "read -r line; case \"$line\" in *'\"request_id\":\"req-1\"'*) printf '%s\\n' '{REFUSED}';; *) echo bad; esac"
        );
        let response = block_on(sh(&script, DEFAULT_TIMEOUT).send(&request())).unwrap();
        match response.outcome {
            Outcome::Refused { refusal } => assert_eq!(refusal.code, RefusalCode::Unmanaged),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_missing_command_is_a_spawn_error() {
        let c = GuardCommand {
            program: "/nonexistent/ugos-guard-transport".into(),
            args: vec![],
            timeout: DEFAULT_TIMEOUT,
        };
        assert!(matches!(
            block_on(c.send(&request())),
            Err(TransportError::Spawn { .. })
        ));
    }

    #[test]
    fn output_that_is_not_a_response_is_an_error_with_stderr() {
        let c = sh(
            "cat >/dev/null; echo hello; echo 'denied by host' >&2; exit 255",
            DEFAULT_TIMEOUT,
        );
        match block_on(c.send(&request())) {
            Err(TransportError::NotJson { status, detail }) => {
                assert_eq!(status, "exit 255");
                assert!(detail.contains("denied by host"), "{detail}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn success_without_an_outcome_receipt_is_not_accepted() {
        let reply = client::parse_response(
            r#"{"schema":1,"request_id":"req-1","status":"ok","result":{},"receipt":null}"#,
        )
        .unwrap();
        assert!(matches!(
            check_answer(&request(), &reply),
            Err(TransportError::Mismatch(_))
        ));
    }

    #[test]
    fn verbose_stderr_does_not_break_the_transport() {
        let c = sh(
            &format!(
                "cat >/dev/null; dd if=/dev/zero bs=65536 count=8 >&2 2>/dev/null && printf '%s' '{REFUSED}'"
            ),
            DEFAULT_TIMEOUT,
        );
        assert!(block_on(c.send(&request())).is_ok());
    }

    #[test]
    fn a_transport_that_never_reads_stdin_is_still_heard() {
        let c = sh(&format!("printf '%s' '{REFUSED}'"), DEFAULT_TIMEOUT);
        assert!(block_on(c.send(&request())).is_ok());
    }

    #[test]
    fn a_slow_guard_times_out() {
        let c = sh("sleep 5", Duration::from_millis(200));
        assert!(matches!(
            block_on(c.send(&request())),
            Err(TransportError::Timeout(_))
        ));
    }

    #[test]
    fn an_answer_to_another_request_is_rejected() {
        let other = REFUSED.replace("req-1", "req-2");
        let c = sh(
            &format!("cat >/dev/null; printf '%s' '{other}'"),
            DEFAULT_TIMEOUT,
        );
        assert!(matches!(
            block_on(c.send(&request())),
            Err(TransportError::Mismatch(_))
        ));
        let v2 = REFUSED.replace("\"schema\":1", "\"schema\":2");
        let c = sh(
            &format!("cat >/dev/null; printf '%s' '{v2}'"),
            DEFAULT_TIMEOUT,
        );
        assert!(matches!(
            block_on(c.send(&request())),
            Err(TransportError::Mismatch(_))
        ));
        // `-` is the id of a request the guard could not read: fine as a refusal.
        let unread = REFUSED.replace("req-1", "-");
        let c = sh(
            &format!("cat >/dev/null; printf '%s' '{unread}'"),
            DEFAULT_TIMEOUT,
        );
        assert!(block_on(c.send(&request())).is_ok());
    }
}
