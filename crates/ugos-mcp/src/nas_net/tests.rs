//! Exercise the real MCP router in memory, with a synthetic cached session.
use super::{Ipv6Mode, Mtu, ProxyChange, iface_change, proxy_change};
use crate::{TargetConfig, UgosMcp};
use rmcp::ServiceExt;
use serde_json::{Value, from_value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::net::TcpListener;
use tokio::time::{Duration, timeout};
use ugos_client::{Credentials, Session, TlsPolicy, UgosClient};

struct Harness {
    rpc: BufReader<DuplexStream>,
    listener: TcpListener,
}

impl Harness {
    async fn start() -> anyhow::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let creds = Credentials {
            username: "fixture".into(),
            password: String::new(),
            otp: None,
            otp_secret: None,
        };
        let client = UgosClient::from_session(
            "127.0.0.1",
            port,
            creds.clone(),
            Session {
                token: "synthetic-session".into(),
                public_key: String::new(),
            },
            &TlsPolicy::Insecure,
        )?;
        let server = UgosMcp::new(vec![TargetConfig {
            name: "fixture".into(),
            host: "127.0.0.1".into(),
            port,
            creds,
        }]);
        assert!(server.clients["fixture"].set(client).is_ok());
        let (peer, transport) = tokio::io::duplex(65536);
        let _server = tokio::spawn(async move {
            server
                .serve(transport)
                .await?
                .waiting()
                .await
                .map_err(anyhow::Error::from)
        });
        let mut harness = Self {
            rpc: BufReader::new(peer),
            listener,
        };
        harness.send(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}})).await?;
        assert!(harness.receive().await?["result"]["capabilities"]["tools"].is_object());
        harness
            .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await?;
        Ok(harness)
    }

    async fn send(&mut self, request: Value) -> anyhow::Result<()> {
        self.rpc
            .get_mut()
            .write_all(format!("{request}\n").as_bytes())
            .await?;
        Ok(())
    }
    async fn receive(&mut self) -> anyhow::Result<Value> {
        let mut line = String::new();
        let _ = timeout(Duration::from_secs(5), self.rpc.read_line(&mut line)).await??;
        Ok(serde_json::from_str(&line)?)
    }
    async fn request(&mut self, name: &str, args: Value) -> anyhow::Result<()> {
        self.send(json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":args}})).await
    }
    async fn text(&mut self) -> anyhow::Result<String> {
        let reply = self.receive().await?;
        assert_eq!(reply["id"], 2);
        Ok(reply["result"]["content"][0]["text"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("unexpected reply: {reply}"))?
            .to_owned())
    }
}

#[tokio::test]
async fn refuses_writes_before_transport() -> anyhow::Result<()> {
    let mut h = Harness::start().await?;
    for (name, args) in [
        (
            "ugos_network_create",
            json!({"name":"test-net","interface":"eth0","target":"missing"}),
        ),
        (
            "ugos_network_delete",
            json!({"name":"test-net","target":"missing"}),
        ),
    ] {
        h.request(name, args).await?;
        assert_eq!(
            h.text().await?,
            "unknown target 'missing', available: fixture"
        );
    }
    assert!(
        timeout(Duration::from_millis(20), h.listener.accept())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn invalid_nas_changes_never_reach_transport() -> anyhow::Result<()> {
    let mut h = Harness::start().await?;
    for (name, args, reason) in [
        ("ugos_net_set", json!({"name":"eth0"}), "nothing to change"),
        (
            "ugos_net_set",
            json!({"name":"eth0","ipv6":"bad","force":true}),
            "ipv6 is auto, off or static, not 'bad'",
        ),
        (
            "ugos_net_set",
            json!({"name":"eth0","mtu":"large"}),
            "the MTU 'large' is a number or 'auto'",
        ),
        ("ugos_net_dns_set", json!({}), "nothing to change"),
        (
            "ugos_net_proxy_set",
            json!({"all":"x:80","https":"y:90"}),
            "give all, or http and/or https, or off",
        ),
        (
            "ugos_net_proxy_set",
            json!({"http":"missing"}),
            "'missing' is not IP:PORT",
        ),
        (
            "ugos_net_proxy_set",
            json!({"https":"x:bad"}),
            "'bad' is not a port",
        ),
        (
            "ugos_net_bond_create",
            json!({"ports":["eth0"]}),
            "a bond needs two or more ports",
        ),
        (
            "ugos_net_bridge_create",
            json!({"ports":["eth0"]}),
            "a bridge needs two or more ports",
        ),
        (
            "ugos_net_bridge_create_virtual",
            json!({"ports":[]}),
            "a virtual bridge needs a port",
        ),
        (
            "ugos_net_wifi_radio",
            json!({"iface":"wlan0"}),
            "give on as true or false",
        ),
        (
            "ugos_net_wifi_connect",
            json!({"iface":"wlan0"}),
            "give the network name (ssid)",
        ),
        (
            "ugos_net_wifi_edit",
            json!({"iface":"wlan0"}),
            "give the network name (ssid)",
        ),
        (
            "ugos_net_wifi_forget",
            json!({"iface":"wlan0"}),
            "give the network name (ssid)",
        ),
        (
            "ugos_net_flow_enable",
            json!({"position":1}),
            "give on as true or false",
        ),
        (
            "ugos_net_flow_add",
            json!({"interface":"all","max_rate":100}),
            "give all_ports, ports or services",
        ),
        (
            "ugos_net_flow_add",
            json!({"interface":"all","max_rate":100,"ports":"80","protocol":"bad"}),
            "the protocol is tcp, udp or all",
        ),
    ] {
        h.request(name, args).await?;
        assert_eq!(h.text().await?, format!("error: {reason}"), "{name}");
    }
    assert!(
        timeout(Duration::from_millis(20), h.listener.accept())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn router_rejects_malformed_arguments() -> anyhow::Result<()> {
    let mut h = Harness::start().await?;
    for (name, args) in [
        ("ugos_net_set", json!({"name":"eth0","force":"true"})),
        ("ugos_net_flow_remove", json!({"position":-1})),
        ("ugos_net_wifi_radio", json!({"on":true})),
        ("ugos_net_flow_add", json!({"interface":"all"})),
    ] {
        h.request(name, args).await?;
        let reply = h.receive().await?;
        assert_eq!(reply["result"]["isError"], true, "{name}: {reply}");
        assert!(
            reply["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|text| text.starts_with("failed to deserialize parameters:")),
            "{name}: {reply}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn dispatches_to_expected_first_endpoint() -> anyhow::Result<()> {
    let mut h = Harness::start().await?;
    for (name, args, path) in [
        ("ugos_network_list", json!({}), "ShowNetworkList"),
        (
            "ugos_network_show",
            json!({"name":"test-net"}),
            "GetNetworkByName",
        ),
        ("ugos_net_list", json!({"target":"FIXTURE"}), "iface/list"),
        ("ugos_net_show", json!({"name":"eth0"}), "iface/list"),
        ("ugos_net_general", json!({}), "general/get"),
        (
            "ugos_net_gateway_order",
            json!({"ifaces":["eth0"],"ipv6":true}),
            "general/gateway_get",
        ),
        ("ugos_net_bond_candidates", json!({}), "bond/selectable"),
        ("ugos_net_bridge_candidates", json!({}), "bridge/selectable"),
        (
            "ugos_net_bond_delete",
            json!({"name":"bond0"}),
            "iface/has_firewall",
        ),
        (
            "ugos_net_bridge_delete",
            json!({"name":"br0"}),
            "iface/has_firewall",
        ),
        (
            "ugos_net_wifi_status",
            json!({"iface":"wlan0"}),
            "wifi/service_status",
        ),
        (
            "ugos_net_wifi_list",
            json!({"iface":"wlan0","rescan":true}),
            "wifi/list",
        ),
        ("ugos_net_flow_list", json!({}), "flow/get"),
        ("ugos_net_flow_services", json!({}), "flow/application"),
        ("ugos_net_flow_remove", json!({"position":1}), "flow/get"),
        (
            "ugos_net_flow_enable",
            json!({"position":1,"on":false}),
            "flow/get",
        ),
        (
            "ugos_net_flow_add",
            json!({"interface":"all","services":["example"],"max_rate":100}),
            "flow/application",
        ),
        (
            "ugos_net_flow_add",
            json!({"interface":"all","all_ports":true,"max_rate":100}),
            "flow/get",
        ),
    ] {
        h.request(name, args).await?;
        // Stop at the TLS handshake: no server, login or HTTP write.
        let (socket, peer) = timeout(Duration::from_secs(5), h.listener.accept()).await??;
        assert!(peer.ip().is_loopback());
        drop(socket);
        let text = h.text().await?;
        assert!(
            text.starts_with("error: request to ") && text.contains(&format!("/network/{path}?")),
            "{name}: {text}"
        );
        assert!(!text.contains("synthetic-session"));
    }
    Ok(())
}

#[test]
fn interface_defaults_and_explicit_overrides() -> anyhow::Result<()> {
    let p = from_value(
        json!({"name":"eth0","gateway":"127.0.0.1","ipv6":"static","ipv6_prefix":64,"mtu":"AuTo","default_route":false}),
    )?;
    let change = iface_change(&p)?;
    assert!(!p.force && p.target.is_empty());
    assert_eq!(change.ipv4_protocol.as_deref(), Some("static"));
    assert_eq!(change.ipv4_route, Some(false));
    assert_eq!(change.ipv6_prefix, Some(64));
    assert!(matches!(change.ipv6_mode, Some(Ipv6Mode::Static)));
    assert!(matches!(change.mtu, Some(Mtu::Auto)));
    let explicit = iface_change(&from_value(
        json!({"name":"eth0","ip":"127.0.0.2","ipv4_protocol":"dhcp","mtu":"1500","ipv6":"off"}),
    )?)?;
    assert_eq!(explicit.ipv4_protocol.as_deref(), Some("dhcp"));
    assert!(matches!(explicit.mtu, Some(Mtu::Value(1500))));
    assert!(matches!(explicit.ipv6_mode, Some(Ipv6Mode::Off)));
    let v6 = iface_change(&from_value(json!({"name":"eth0","ipv6":"auto"}))?)?;
    assert!(matches!(v6.ipv6_mode, Some(Ipv6Mode::Auto)));
    assert!(v6.ipv4_protocol.is_none());
    Ok(())
}

#[test]
fn proxy_modes_preserve_ports_and_pair_auth() -> anyhow::Result<()> {
    let parse = |args| -> anyhow::Result<_> { Ok(proxy_change(&from_value(args)?)?) };
    assert!(matches!(
        parse(json!({"off":true,"all":"invalid"}))?,
        ProxyChange::Off
    ));
    assert!(
        matches!(parse(json!({"all":"127.0.0.1:80","local":true,"user":"fixture"}))?,ProxyChange::All{host,port:80,local:true,auth:None} if host=="127.0.0.1")
    );
    assert!(
        matches!(parse(json!({"http":"127.0.0.1:81","https":"127.0.0.2:82","user":"fixture","password":"dummy"}))?,ProxyChange::Split{http:Some((a,81)),https:Some((b,82)),local:false,auth:Some((u,p))} if a=="127.0.0.1" && b=="127.0.0.2" && u=="fixture" && p=="dummy")
    );
    Ok(())
}
