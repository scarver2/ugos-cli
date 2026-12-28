//! The logs of a container and of a compose project, as the Docker app reads
//! them: over a WebSocket that first sends what is already there and then
//! what is written from now on.
//!
//! The frames are JSON, `{"type": ..., "data": {"code", "text", ...}}`. Code
//! `200` carries text, `2001` is a ping the client has to answer, `2002` is
//! ignored. A frame can end in the middle of a line, so a caller that cares
//! about lines has to join the text first.

use std::time::Duration;

use serde_json::{Value, json};

use crate::client::UgosClient;
use crate::error::{Result, UgosError};
use crate::ws::Socket;

/// What the stream is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Container,
    Project,
}

/// An open log stream.
#[derive(Debug)]
pub struct LogStream {
    socket: Socket,
    kind: Kind,
}

/// The answer to the NAS's ping, in the form the web UI sends it.
fn pong(kind: Kind) -> Value {
    match kind {
        Kind::Container => {
            json!({"type": "docker-log", "data": {"code": 2001, "msg": "", "text": ""}})
        }
        Kind::Project => {
            json!({"type": "compose-log", "data": {"code": 2001, "msg": "pong", "text": ""}})
        }
    }
}

impl LogStream {
    /// Open the log of a container.
    ///
    /// # Errors
    ///
    /// Returns [`UgosError::Socket`] when the stream cannot be opened.
    pub async fn container(client: &UgosClient, id: &str) -> Result<Self> {
        let socket = Socket::open(
            client,
            "docker/container/ShowContainerLogsFollow",
            &[("containerId", id), ("rawData", "true")],
        )
        .await?;
        Ok(Self {
            socket,
            kind: Kind::Container,
        })
    }

    /// As [`LogStream::container`], but the stream breaks at a message
    /// longer than `max_message` bytes, so no single message can fill the
    /// memory. A log message without a text is an error, and `None` from
    /// [`LogStream::next_text`] means the NAS closed the stream normally. `id` must be the container's full id.
    ///
    /// # Errors
    ///
    /// Returns [`UgosError::Socket`] when the stream cannot be opened.
    pub async fn container_limited(
        client: &UgosClient,
        id: &str,
        max_message: usize,
    ) -> Result<Self> {
        let socket = Socket::open_limited(
            client,
            "docker/container/ShowContainerLogsFollow",
            &[("containerId", id), ("rawData", "true")],
            max_message,
        )
        .await?;
        Ok(Self {
            socket,
            kind: Kind::Container,
        })
    }

    /// Open the log of a compose project: every service, each line with the
    /// service's name in front.
    ///
    /// # Errors
    ///
    /// Returns [`UgosError::Socket`] when the stream cannot be opened.
    pub async fn project(client: &UgosClient, name: &str) -> Result<Self> {
        let mut socket = Socket::open(
            client,
            "docker/compose/GetProjectLogs",
            &[("projectName", name)],
        )
        .await?;
        // The NAS sends nothing until the client has said hello.
        socket
            .send_json(&json!({"type": "docker-project-log",
                "data": {"code": 200, "msg": "", "text": "", "columns": 200, "rows": 50}}))
            .await?;
        Ok(Self {
            socket,
            kind: Kind::Project,
        })
    }

    /// The next piece of log text, or `None` when the NAS ended the stream.
    ///
    /// # Errors
    ///
    /// Returns [`UgosError::Socket`] when the connection breaks, or when the
    /// NAS answers with an error code.
    pub async fn next_text(&mut self) -> Result<Option<String>> {
        loop {
            let Some(frame) = self.socket.next_json().await? else {
                return Ok(None);
            };
            let data = &frame["data"];
            match data["code"].as_i64() {
                Some(2001) => self.socket.send_json(&pong(self.kind)).await?,
                Some(2002) => {}
                Some(200) => match data["text"].as_str() {
                    Some("") => {}
                    Some(text) => return Ok(Some(text.to_owned())),
                    None if self.socket.is_strict() => {
                        return Err(UgosError::Socket("a log message has no text".to_owned()));
                    }
                    None => {}
                },
                other => {
                    let msg = data["msg"].as_str().unwrap_or("");
                    return Err(UgosError::Socket(format!(
                        "the NAS answered with code {} {msg}",
                        other.map_or_else(|| "?".to_owned(), |c| c.to_string())
                    )));
                }
            }
        }
    }

    /// Read what is there already: everything up to the first pause of
    /// `quiet`, or `max_bytes`. The NAS sends the backlog in a burst, so a
    /// pause means it is done.
    ///
    /// # Errors
    ///
    /// Returns [`UgosError::Socket`] when the connection breaks.
    pub async fn backlog(&mut self, quiet: Duration, max_bytes: usize) -> Result<String> {
        let mut text = String::new();
        while text.len() < max_bytes {
            match tokio::time::timeout(quiet, self.next_text()).await {
                Ok(Ok(Some(piece))) => text.push_str(&piece),
                Ok(Ok(None)) | Err(_) => break,
                Ok(Err(e)) => return Err(e),
            }
        }
        Ok(text)
    }

    /// Close the stream.
    pub async fn close(&mut self) {
        self.socket.close().await;
    }
}

/// Take out the colour and cursor codes of a terminal, and turn `\r\n` into
/// `\n`. The project log is written for a terminal and full of them.
#[must_use]
pub fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => match chars.peek() {
                // A control sequence: up to its final letter (or `~`).
                Some('[') => {
                    let _ = chars.next();
                    for d in chars.by_ref() {
                        if d.is_ascii_alphabetic() || d == '~' {
                            break;
                        }
                    }
                }
                // A system command such as the window title: up to BEL, or
                // up to the string terminator `ESC \`.
                Some(']') => {
                    let _ = chars.next();
                    while let Some(d) = chars.next() {
                        if d == '\u{7}' {
                            break;
                        }
                        if d == '\u{1b}' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            },
            '\r' if chars.peek() == Some(&'\n') => {}
            other => out.push(other),
        }
    }
    out
}

/// The last `lines` lines of the log of a container, read from the stream.
///
/// # Errors
///
/// Returns [`UgosError::Socket`] when the stream cannot be read.
pub async fn container_tail(client: &UgosClient, id: &str, lines: usize) -> Result<String> {
    let mut stream = LogStream::container(client, id).await?;
    let text = stream.backlog(BACKLOG_PAUSE, BACKLOG_MAX).await;
    stream.close().await;
    Ok(super::dockerview::tail(&plain(&text?), lines))
}

/// The last `lines` lines of the log of a compose project.
///
/// # Errors
///
/// Returns [`UgosError::Socket`] when the stream cannot be read.
pub async fn project_tail(client: &UgosClient, name: &str, lines: usize) -> Result<String> {
    let mut stream = LogStream::project(client, name).await?;
    let text = stream.backlog(BACKLOG_PAUSE, BACKLOG_MAX).await;
    stream.close().await;
    Ok(super::dockerview::tail(&plain(&text?), lines))
}

/// A pause this long means the backlog is complete.
pub const BACKLOG_PAUSE: Duration = Duration::from_millis(700);

/// How much backlog to take at most.
pub const BACKLOG_MAX: usize = 4 * 1024 * 1024;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use futures_util::{SinkExt, StreamExt};
    use serde_json::json;
    use tokio::io::AsyncWriteExt;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::protocol::frame::{
        CloseFrame, Frame,
        coding::{CloseCode, Data, OpCode},
    };

    use super::{LogStream, plain};
    use crate::{Credentials, Session, TlsPolicy, UgosClient};

    fn text(text: &str) -> Message {
        Message::text(
            json!({"type": "docker-log", "data": {"code": 200, "text": text}}).to_string(),
        )
    }

    /// Open a limited stream to a loopback server that sends `messages`.
    async fn stream(messages: Vec<Message>, max_message: usize) -> LogStream {
        stream_then(messages, max_message, End::Wait).await
    }

    /// What the server does after its last message.
    #[derive(Debug, Clone, Copy)]
    enum End {
        /// Wait for the client to hang up.
        Wait,
        /// End the TLS connection properly, without a WebSocket close.
        CloseTls,
        /// Drop the TCP connection.
        Drop,
    }

    async fn stream_then(messages: Vec<Message>, max_message: usize, end: End) -> LogStream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (acceptor, _) = crate::registry::behavior::identity();
        let _server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(tls).await.unwrap();
            for message in messages {
                let _ = socket.send(message).await;
            }
            match end {
                End::Wait => while let Some(Ok(_)) = socket.next().await {},
                End::CloseTls => socket.get_mut().shutdown().await.unwrap(),
                End::Drop => {}
            }
        });
        let client = UgosClient::from_session(
            "127.0.0.1",
            port,
            Credentials {
                username: "fixture".into(),
                password: "fake".into(),
                otp: None,
                otp_secret: None,
            },
            Session {
                token: "offline-session".into(),
                public_key: String::new(),
            },
            &TlsPolicy::Insecure,
        )
        .unwrap();
        LogStream::container_limited(&client, "id", max_message)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_message_over_the_limit_breaks_a_limited_stream() {
        let long = "long-line ".repeat(200);
        let mut source = stream(vec![text("short"), text(&long)], 1024).await;
        assert_eq!(source.next_text().await.unwrap().unwrap(), "short");
        let error = source.next_text().await.unwrap_err().to_string();
        assert!(!error.contains("long-line"), "{error}");
        // The same message passes under a larger limit.
        let mut source = stream(vec![text(&long)], 4096).await;
        assert_eq!(source.next_text().await.unwrap().unwrap(), long);
    }

    #[tokio::test]
    async fn only_a_normal_close_ends_a_limited_stream() {
        let close = |code| {
            Message::Close(Some(CloseFrame {
                code,
                reason: "".into(),
            }))
        };
        let mut source = stream(vec![text("a"), close(CloseCode::Normal)], 4096).await;
        assert_eq!(source.next_text().await.unwrap().unwrap(), "a");
        assert_eq!(source.next_text().await.unwrap(), None);
        // The end is reported once; what follows it is not another one.
        assert!(source.next_text().await.is_err());
        for last in [
            close(CloseCode::Error),
            Message::Close(None),
            Message::text("not json"),
            Message::binary("not json"),
        ] {
            let mut source = stream(vec![text("a"), last.clone()], 4096).await;
            assert_eq!(source.next_text().await.unwrap().unwrap(), "a");
            // A message that is passed over would leave this waiting forever.
            let next = tokio::time::timeout(Duration::from_secs(5), source.next_text())
                .await
                .unwrap();
            assert!(next.is_err(), "{last:?}");
        }
    }

    #[tokio::test]
    async fn a_connection_that_just_ends_is_not_the_end_of_a_limited_stream() {
        for end in [End::CloseTls, End::Drop] {
            for messages in [vec![], vec![text("a")]] {
                let count = messages.len();
                let mut source = stream_then(messages, 4096, end).await;
                for _ in 0..count {
                    assert_eq!(source.next_text().await.unwrap().unwrap(), "a");
                }
                // The WebSocket library reports the break once and a bare end
                // from then on, which must not pass for a normal one.
                for _ in 0..2 {
                    assert!(source.next_text().await.is_err(), "{end:?}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_log_message_without_a_text_breaks_a_limited_stream() {
        let frame = |data: serde_json::Value| {
            Message::text(json!({"type": "docker-log", "data": data}).to_string())
        };
        for bad in [
            json!({"code": 200}),
            json!({"code": 200, "text": null}),
            json!({"code": 200, "text": 5}),
            json!({"code": 200, "text": ["bad-text"]}),
        ] {
            let messages = vec![text("a"), text(""), frame(bad.clone()), text("b")];
            let mut source = stream(messages, 4096).await;
            // An empty text is a text, and is passed over.
            assert_eq!(source.next_text().await.unwrap().unwrap(), "a");
            let error = source.next_text().await.unwrap_err().to_string();
            assert!(!error.contains("bad-text"), "{error}");
        }
    }

    #[tokio::test]
    async fn invalid_utf8_breaks_the_stream_without_being_quoted() {
        let mut bytes = text("bad-line").into_data().to_vec();
        let at = bytes.windows(3).position(|w| w == b"bad").unwrap();
        bytes[at] = 0xff;
        let frame = Frame::message(bytes, OpCode::Data(Data::Text), true);
        let mut source = stream(vec![text("good"), Message::Frame(frame)], 4096).await;
        assert_eq!(source.next_text().await.unwrap().unwrap(), "good");
        let error = source.next_text().await.unwrap_err().to_string();
        assert!(!error.contains("line"), "{error}");
    }

    #[test]
    fn colours_and_carriage_returns_are_taken_out() {
        assert_eq!(
            plain("\u{1b}[36mworker-1  | \u{1b}[0mready\r\n"),
            "worker-1  | ready\n"
        );
        assert_eq!(plain("a\r\nb"), "a\nb");
        assert_eq!(plain("plain"), "plain");
    }

    #[test]
    fn the_window_title_is_taken_out() {
        assert_eq!(plain("\u{1b}]0;root@c: /\u{7}root@c:/# "), "root@c:/# ");
        assert_eq!(plain("\u{1b}]0;t\u{1b}\\x"), "x");
        assert_eq!(plain("a\u{1b}[3~b"), "ab");
    }

    #[test]
    fn a_lone_return_stays() {
        assert_eq!(plain("50%\r60%"), "50%\r60%");
    }
}
