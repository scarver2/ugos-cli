//! Ordered HTTP fixtures with an inert session and no login or redirects.
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use super::{Credentials, Session, UgosClient};
use crate::TlsPolicy;

pub type Test<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub struct Scratch(pub PathBuf);
impl Scratch {
    pub fn new() -> Test<Self> {
        let path = std::env::temp_dir().join(format!("ugos-fixture-{}", getrandom::u64()?));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Part(String, Vec<u8>);
pub fn file(name: &str, data: Vec<u8>) -> Part {
    Part(format!(r#"name="file"; filename="{name}""#), data)
}
pub fn field(name: &str, data: &str) -> Part {
    Part(format!(r#"name="{name}""#), data.as_bytes().to_vec())
}

enum Body {
    Empty,
    Json(Value),
    Multipart(Vec<Part>),
}

pub struct Step {
    path: &'static str,
    body: Body,
    reply: Vec<u8>,
    mime: &'static str,
}

pub fn get(path: &'static str, data: Value) -> Step {
    let mut envelope = json!({"code":200,"msg":"ok"});
    envelope["data"] = data;
    Step {
        path,
        body: Body::Empty,
        reply: envelope.to_string().into_bytes(),
        mime: "application/json",
    }
}
pub fn post(path: &'static str, body: Value) -> Step {
    Step {
        body: Body::Json(body),
        ..get(path, json!({}))
    }
}
pub fn upload(path: &'static str, parts: Vec<Part>) -> Step {
    Step {
        body: Body::Multipart(parts),
        ..get(path, json!({}))
    }
}
impl Step {
    pub fn fail(mut self, code: i32) -> Self {
        self.reply = json!({"code":code,"msg":"fixture error","data":{}})
            .to_string()
            .into_bytes();
        self
    }
    pub fn bytes(mut self, bytes: Vec<u8>) -> Self {
        self.mime = "application/octet-stream";
        self.reply = bytes;
        self
    }

    async fn serve(self, stream: TcpStream) -> Test {
        let mut input = BufReader::new(stream);
        let mut line = String::new();
        let _ = input.read_line(&mut line).await?;
        let method = if matches!(self.body, Body::Empty) {
            "GET"
        } else {
            "POST"
        };
        let target = match self.path.split_once('?') {
            Some((path, query)) if method == "GET" => format!("{path}?token=fixture&{query}"),
            Some(_) => format!("{}&token=fixture", self.path),
            None => format!("{}?token=fixture", self.path),
        };
        assert_eq!(line, format!("{method} /ugreen/{target} HTTP/1.1\r\n"));
        let mut length = 0;
        let mut boundary = String::new();
        loop {
            line.clear();
            assert!(input.read_line(&mut line).await? > 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse()?;
                }
                if name.eq_ignore_ascii_case("content-type")
                    && let Some(b) = value.trim().strip_prefix("multipart/form-data; boundary=")
                {
                    boundary = b.to_owned();
                }
            }
        }
        let mut bytes = vec![0; length];
        let _ = input.read_exact(&mut bytes).await?;
        match self.body {
            Body::Empty => assert_eq!(bytes.len(), 0),
            Body::Json(expected) => assert_eq!(serde_json::from_slice::<Value>(&bytes)?, expected),
            Body::Multipart(parts) => {
                assert_ne!(boundary, "");
                let mut rest = bytes.as_slice();
                for Part(field, data) in parts {
                    let head =
                        format!("--{boundary}\r\nContent-Disposition: form-data; {field}\r\n\r\n");
                    rest = rest
                        .strip_prefix(head.as_bytes())
                        .ok_or_else(|| format!("missing multipart field {field}"))?;
                    rest = rest
                        .strip_prefix(data.as_slice())
                        .ok_or_else(|| format!("wrong bytes for {field}"))?;
                    rest = rest.strip_prefix(b"\r\n").ok_or("missing part separator")?;
                }
                assert!(rest == format!("--{boundary}--\r\n").as_bytes());
            }
        }
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.mime,
            self.reply.len()
        );
        input.get_mut().write_all(headers.as_bytes()).await?;
        input.get_mut().write_all(&self.reply).await?;
        Ok(())
    }
}

pub struct Server(oneshot::Sender<()>, tokio::task::JoinHandle<Test>);
impl Server {
    pub async fn finish(self) -> Test {
        let _ = self.0.send(());
        self.1.await?
    }
}

pub async fn setup(steps: Vec<Step>) -> Test<(UgosClient, Server)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut client = UgosClient::from_session(
        "127.0.0.1",
        addr.port(),
        Credentials {
            username: String::new(),
            password: String::new(),
            otp: None,
            otp_secret: None,
        },
        Session {
            token: "fixture".into(),
            public_key: String::new(),
        },
        &TlsPolicy::Insecure,
    )?
    .without_reauthentication();
    client.base_url = format!("http://{addr}/ugreen");
    client.http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?;
    let (shutdown, mut stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut expected = steps.into_iter();
        loop {
            tokio::select! {
                _ = &mut stopped => {
                    assert_eq!(expected.len(), 0, "missing requests");
                    return Ok(());
                }
                incoming = listener.accept() => {
                    let step = expected.next().ok_or("unexpected request")?;
                    step.serve(incoming?.0).await?;
                }
            }
        }
    });
    Ok((client, Server(shutdown, task)))
}
