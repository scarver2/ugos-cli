//! Ordered loopback exchanges for account operations, including read-after-write.
#![allow(clippy::unwrap_used)]

use crate::{Credentials, UgosClient};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

pub struct Step {
    method: &'static str,
    path: &'static str,
    body: Option<Value>,
    fragments: Vec<String>,
    code: i32,
    data: Value,
}

pub fn get(path: &'static str, data: Value) -> Step {
    Step {
        method: "GET",
        path,
        body: None,
        fragments: vec![],
        code: 200,
        data,
    }
}
pub fn post(path: &'static str, body: Value) -> Step {
    Step {
        method: "POST",
        body: Some(body),
        ..get(path, json!({}))
    }
}
pub fn delete(path: &'static str, body: Value) -> Step {
    Step {
        method: "DELETE",
        ..post(path, body)
    }
}
pub fn upload(path: &'static str, parts: &[&str], data: Value) -> Step {
    Step {
        method: "POST",
        fragments: parts.iter().map(ToString::to_string).collect(),
        ..get(path, data)
    }
}
impl Step {
    pub const fn fail(mut self, code: i32) -> Self {
        self.code = code;
        self
    }
}

pub struct Mock(tokio::task::JoinHandle<()>);
impl Mock {
    pub async fn finish(self) {
        tokio::time::timeout(std::time::Duration::from_secs(3), self.0)
            .await
            .unwrap()
            .unwrap();
    }
}

pub async fn setup(steps: Vec<Step>) -> (UgosClient, Mock) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ugreen", listener.local_addr().unwrap());
    let key = STANDARD.encode(crate::test_support::rsa_pem());
    let server = tokio::spawn(async move {
        let login = [
            Step {
                method: "POST",
                ..get("verify/check", json!({}))
            },
            Step {
                method: "POST",
                ..get("verify/login", json!({"token":"fixture"}))
            },
        ];
        for step in login.into_iter().chain(steps) {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await.unwrap();
            let mut words = line.split_whitespace();
            assert_eq!(words.next(), Some(step.method), "{line}");
            assert_eq!(
                words.next().unwrap().split('?').next().unwrap(),
                format!("/ugreen/v1/{}", step.path)
            );
            let mut len = 0;
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).await.unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
            }
            let mut bytes = vec![0; len];
            let _ = reader.read_exact(&mut bytes).await.unwrap();
            if let Some(expected) = step.body {
                assert_eq!(
                    serde_json::from_slice::<Value>(&bytes).unwrap(),
                    expected,
                    "{}",
                    step.path
                );
            }
            for part in step.fragments {
                assert!(
                    String::from_utf8_lossy(&bytes).contains(&part),
                    "missing {part}"
                );
            }
            let extra = if step.path == "verify/check" {
                format!("x-rsa-token: {key}\r\n")
            } else {
                String::new()
            };
            let reply = json!({"code":step.code,"msg":"fixture","data":step.data}).to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        }
    });
    let client = UgosClient::connect_for_test(
        &url,
        Credentials {
            username: "fixture".into(),
            password: "fixture".into(),
            otp: None,
            otp_secret: None,
        },
    )
    .await
    .unwrap();
    (client.without_reauthentication(), Mock(server))
}
