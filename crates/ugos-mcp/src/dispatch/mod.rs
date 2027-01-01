//! Exercise the generated tool router over JSON-RPC, including argument decoding.
#![allow(clippy::unwrap_used)]

mod reads;
mod targets;
mod validation;

use std::time::Duration;

use rmcp::ServiceExt;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::time::timeout;
use ugos_client::{Credentials, Session, TlsPolicy, UgosClient};

use crate::{TargetConfig, UgosMcp};

struct Rpc {
    stream: BufReader<DuplexStream>,
    id: u32,
}

fn network_spec() -> Value {
    json!({
        "networkUUID":"net-1", "networkName":"lab", "networkType":"bridge",
        "networkMode":"bridge", "mappingNetwork":"eth0",
        "enableIpv4":false, "allocateIpv4":false, "ipv4Subnet":"", "ipv4Gateway":"",
        "ipv4DHCPStartIp":"", "ipv4DHCPEndIp":"",
        "enableIpv6":false, "allocateIpv6":false, "ipv6Subnet":"", "ipv6Gateway":"",
        "ipv6DHCPStartIp":"", "ipv6DHCPEndIp":""
    })
}

fn target(name: &str, port: u16) -> TargetConfig {
    TargetConfig {
        name: name.into(),
        host: "127.0.0.1".into(),
        port,
        creds: Credentials {
            username: "fixture-user".into(),
            password: "fixture-password".into(),
            otp: None,
            otp_secret: None,
        },
    }
}

impl Rpc {
    async fn start(targets: Vec<TargetConfig>) -> Self {
        let server = UgosMcp::new(targets);
        // Populate every cell so even a routing regression cannot trigger
        // login, certificate probing or a write to the known-hosts store.
        for t in &server.targets {
            let session = Session {
                token: "fixture-token".into(),
                public_key: String::new(),
            };
            let client = UgosClient::from_session(
                &t.host,
                t.port,
                t.creds.clone(),
                session,
                &TlsPolicy::Insecure,
            )
            .unwrap();
            server.clients[&t.name].set(client).unwrap();
        }
        let (client, transport) = tokio::io::duplex(65536);
        let _server = tokio::spawn(async move {
            let _quit = server
                .serve(transport)
                .await
                .unwrap()
                .waiting()
                .await
                .unwrap();
        });
        let mut rpc = Self {
            stream: BufReader::new(client),
            id: 0,
        };
        let init = rpc
            .request(
                "initialize",
                json!({
                    "protocolVersion":"2025-11-25", "capabilities":{},
                    "clientInfo":{"name":"matrix","version":"1"}
                }),
            )
            .await;
        assert_eq!(init["result"]["serverInfo"]["name"], "ugos-mcp");
        rpc.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        rpc
    }

    async fn send(&mut self, msg: Value) {
        self.stream
            .get_mut()
            .write_all(format!("{msg}\n").as_bytes())
            .await
            .unwrap();
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.send(json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}))
            .await;
        let mut line = String::new();
        let bytes = timeout(Duration::from_secs(10), self.stream.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert!(bytes > 0, "MCP transport closed");
        assert!(!line.contains("fixture-"));
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], self.id);
        reply
    }

    async fn call(&mut self, name: &str, args: Value) -> Value {
        self.request("tools/call", json!({"name":name,"arguments":args}))
            .await
    }

    async fn text(&mut self, name: &str, args: Value) -> String {
        let reply = self.call(name, args).await;
        let result = &reply["result"];
        assert_eq!(
            result["content"].as_array().map(Vec::len),
            Some(1),
            "{name}: {reply}"
        );
        assert_eq!(result["content"][0]["type"], "text", "{name}");
        assert_ne!(result["isError"], true, "{name}: {reply}");
        result["content"][0]["text"].as_str().unwrap().to_owned()
    }
}
