//! Network link, wireless and traffic-control command scenarios.
use super::*;

fn candidates(bond: bool) -> Step {
    let route = if bond {
        "GET bond/selectable"
    } else {
        "GET bridge/selectable"
    };
    (
        route,
        json!({"ifaces":[{"interface":"eth0","label":"Office"},{"interface":"eth1"}]}),
    )
}
#[tokio::test]
async fn candidates_and_guarded_mutations() -> Result<()> {
    for (kind, bond) in [("bond", true), ("bridge", false)] {
        let args = format!("{kind} candidates");
        assert_eq!(
            json_out(&args, &[candidates(bond)]).await?[1]["interface"],
            "eth1"
        );
        assert!(table(&args, &[candidates(bond)]).await?.contains("Office"));
        reject(
            &format!("{kind} create eth0 eth1"),
            &[candidates(bond), interfaces()],
            "pass --force",
        )
        .await?;
        reject(
            &format!("{kind} create eth0 bad --force"),
            &[candidates(bond)],
            "cannot join",
        )
        .await?;
        reject(
            &format!("{kind} delete link0"),
            &[(
                "GET iface/has_firewall?interface=link0",
                json!({"result":true}),
            )],
            "pass --force",
        )
        .await?;
    }
    Ok(())
}
#[tokio::test]
async fn bond_static_addresses_and_dns() -> Result<()> {
    let (out,posts)=run("bond create eth0 eth1 --mode active-backup --ip 192.0.2.8 --netmask 255.255.255.0 --gateway 192.0.2.1 --dns 192.0.2.2 --dns 192.0.2.3 --default-route --force",Json,&[candidates(true),moved("POST bond/create"),("GET bond/status",json!({"result":2}))],None).await?;
    assert_eq!(
        posts[0],
        json!({"slaves":["eth0","eth1"],"bond_mode":"active-backup","ipv4":{"protocol":"static","ipaddr":"192.0.2.8","netmask":"255.255.255.0","gateway":"192.0.2.1","dns":["192.0.2.2","192.0.2.3"],"route":1}})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&out)?["message"],
        "Created the bond (addresses now: 192.0.2.8, 2001:db8::8)"
    );
    Ok(())
}
#[tokio::test]
async fn bond_dhcp_job_failure() -> Result<()> {
    let (_, posts) = run(
        "bond create eth0 eth1 --force",
        Json,
        &[
            candidates(true),
            moved("POST bond/create"),
            ("GET bond/status", json!({"result":3})),
        ],
        Some("job failed"),
    )
    .await?;
    assert_eq!(posts[0]["ipv4"]["protocol"], "dhcp");
    assert_eq!(posts[0]["ipv4"]["dns"], json!(["", ""]));
    Ok(())
}
async fn deletion(args: &str, route: &'static str, status: &'static str) -> Result<()> {
    let (out, posts) = run(
        args,
        Json,
        &[(route, json!({"result":[]})), (status, json!({"result":2}))],
        None,
    )
    .await?;
    assert_eq!(posts, [json!({"interface":"link0"})]);
    assert_eq!(
        serde_json::from_str::<Value>(&out)?["message"],
        "Deleted 'link0'"
    );
    Ok(())
}
#[tokio::test]
async fn bond_delete() -> Result<()> {
    deletion(
        "bond delete link0 --force",
        "POST bond/delete",
        "GET bond/status",
    )
    .await
}
#[tokio::test]
async fn bridge_delete() -> Result<()> {
    deletion(
        "bridge delete link0 --force",
        "POST bridge/delete",
        "GET bridge/status",
    )
    .await
}
#[tokio::test]
async fn bridge_create() -> Result<()> {
    let out = table(
        "bridge create eth0 eth1 --force",
        &[
            candidates(false),
            moved("POST bridge/create"),
            ("GET bridge/status", json!({"result":2})),
        ],
    )
    .await?;
    assert!(out.contains("Created the bridge (addresses now: 192.0.2.8, 2001:db8::8)"));
    Ok(())
}
#[tokio::test]
async fn virtual_bridge_create() -> Result<()> {
    let (out, posts) = run(
        "bridge create-virtual eth0",
        Table,
        &[
            moved("POST bridge/create_virtual"),
            (
                "GET bridge/status_virtual",
                json!({"status":2,"interfaces":[]}),
            ),
        ],
        None,
    )
    .await?;
    assert_eq!(posts, [json!({"interfaces":["eth0"]})]);
    assert!(out.contains("Created the virtual bridge"));
    Ok(())
}
const CACHE: &str = "GET wifi/list?interface=wlan0&from_cache=1";
const SCAN: &str = "GET wifi/list?interface=wlan0&from_cache=0";
const STATUS: &str = "GET wifi/status?interface=wlan0";
fn networks(route: &'static str) -> Step {
    (
        route,
        json!({"ssid_list":[{"ssid":"Cafe","encryption_key":"off"},{"ssid":"Lab"}],"saved_list":[{"ssid":"Lab","bssid":"example","save_net":1},{"ssid":"Away"}]}),
    )
}
#[tokio::test]
async fn wifi_status_reports_radio_connection_and_failure() -> Result<()> {
    let radio = "GET wifi/service_status?interface=wlan0";
    for (connection, expected) in [
        (Value::Null, "Not connected"),
        (json!({"ssid":""}), "Not connected"),
        (json!({"ssid":"Lab","status":0}), "Connected to 'Lab'"),
        (
            json!({"ssid":"Lab","status":3}),
            "Network 'Lab': the network was not found",
        ),
    ] {
        let steps = [
            (radio, json!({"status":1})),
            (STATUS, json!({"connection":connection})),
        ];
        assert_eq!(
            table("wifi status wlan0", &steps).await?,
            format!("Radio: on\n{expected}\n")
        );
    }
    let steps = [(radio, json!({"status":0})), (STATUS, json!({}))];
    assert_eq!(
        json_out("wifi status wlan0", &steps).await?,
        json!({"radio":false,"connection":null})
    );
    assert_eq!(
        table("wifi status wlan0", &steps).await?,
        "Radio: off\nNot connected\n"
    );
    Ok(())
}
#[tokio::test]
async fn wifi_switches_and_scan_deduplication() -> Result<()> {
    for (state, route) in [
        ("on", "GET wifi/service_start?interface=wlan0"),
        ("off", "GET wifi/service_stop?interface=wlan0"),
    ] {
        assert_eq!(
            json_out(&format!("wifi {state} wlan0"), &[(route, json!({}))]).await?["message"],
            format!("Wi-Fi on 'wlan0' is {state}")
        );
    }
    let out = table("wifi list wlan0 --rescan", &[networks(SCAN)]).await?;
    assert_eq!(out.matches("Lab").count(), 1);
    assert!(out.contains("Away") && out.contains("Cafe") && out.contains("open"));
    assert_eq!(
        json_out("wifi list wlan0", &[networks(CACHE)]).await?["saved_list"][1]["ssid"],
        "Away"
    );
    Ok(())
}
#[tokio::test]
async fn wifi_open_connect_without_prompt() -> Result<()> {
    let (out, posts) = run(
        "wifi connect wlan0 Cafe",
        Table,
        &[
            networks(CACHE),
            networks(SCAN),
            ("POST wifi/connection", json!({"status":0,"ssid":"Cafe"})),
        ],
        None,
    )
    .await?;
    assert!(out.contains("Connected to 'Cafe'"));
    assert!(posts[0].get("password").is_none());
    reject(
        "wifi connect wlan0 Cafe",
        &[
            networks(CACHE),
            networks(SCAN),
            ("POST wifi/connection", json!({"status":3,"ssid":"Cafe"})),
        ],
        "not found",
    )
    .await
}
#[tokio::test]
async fn wifi_saved_connect_switches_and_polls() -> Result<()> {
    let (out, posts) = run(
        "wifi connect wlan0 Lab",
        Table,
        &[
            networks(CACHE),
            networks(SCAN),
            ("POST wifi/switching", json!({})),
            (STATUS, json!({"connection":{"ssid":"Lab","status":0}})),
        ],
        None,
    )
    .await?;
    assert_eq!(
        posts,
        [json!({"interface":"wlan0","ssid":"Lab","bssid":"example"})]
    );
    assert!(out.contains("Connected to 'Lab'"));
    Ok(())
}
#[tokio::test]
async fn wifi_edit_and_forget_saved_networks() -> Result<()> {
    for (flag, value) in [("--auto-join", 1), ("--no-auto-join", 0)] {
        let (out, posts) = run(
            &format!("wifi edit wlan0 Lab {flag}"),
            Table,
            &[networks(CACHE), ("POST wifi/conn_editor", json!({}))],
            None,
        )
        .await?;
        assert_eq!(posts[0]["auto_add"], value);
        assert_eq!(posts[0]["save_net"], 1);
        assert!(out.contains("Updated 'Lab'"));
    }
    assert_eq!(
        json_out(
            "wifi forget wlan0 Lab",
            &[networks(CACHE), ("POST wifi/delete", json!({}))]
        )
        .await?["message"],
        "Forgot 'Lab'"
    );
    reject(
        "wifi forget wlan0 Cafe",
        &[networks(CACHE)],
        "no saved network",
    )
    .await
}
const FLOW: &str = "GET flow/get";
fn rule(enabled: i64) -> Step {
    (
        FLOW,
        json!({"list":[{"interface":"all","list":[{"type":"custom","ports":"53","protocol":"udp","target":"dest","min_rate":10,"max_rate":50,"enable":enabled}]}]}),
    )
}
fn empty() -> Step {
    (FLOW, json!({"list":[]}))
}
fn update() -> Step {
    ("POST flow/set", json!({}))
}
fn services() -> Step {
    (
        "POST flow/application",
        json!({"list":[{"name":"Mail","section":"mail.app"},{"name":"Web","section":"web.app"}]}),
    )
}
#[tokio::test]
async fn flow_list_and_services() -> Result<()> {
    let out = table("flow list", &[rule(1)]).await?;
    assert!(out.contains("udp dest 53") && out.contains("10..50"));
    assert_eq!(
        json_out("flow list", &[rule(1)]).await?["list"][0]["interface"],
        "all"
    );
    assert!(
        table("flow services", &[services()])
            .await?
            .contains("mail.app")
    );
    assert_eq!(
        json_out("flow services", &[services()]).await?[1]["name"],
        "Web"
    );
    Ok(())
}
#[tokio::test]
async fn flow_add_custom_all_and_services() -> Result<()> {
    let (_, posts) = run(
        "flow add all --ports 53 --protocol udp --min-rate 10 --max-rate 50",
        Json,
        &[empty(), update(), rule(1)],
        None,
    )
    .await?;
    let sent = &posts[0]["list"][0]["list"][0];
    for key in [
        "type", "ports", "protocol", "target", "min_rate", "max_rate", "enable",
    ] {
        assert_eq!(sent[key], rule(1).1["list"][0]["list"][0][key]);
    }
    let (_, posts) = run(
        "flow add all --all-ports --max-rate 50",
        Json,
        &[empty(), update(), empty()],
        Some("not in the list"),
    )
    .await?;
    assert_eq!(posts[0]["list"][0]["list"][0]["type"], "all");
    let after = (
        FLOW,
        json!({"list":[{"interface":"eth0","list":[{"type":"sys","internal_Servers":["Mail","Web"]}]}]}),
    );
    let (_, posts) = run(
        "flow add eth0 --service mail.app,, --service Web --max-rate 50",
        Json,
        &[interfaces(), services(), empty(), update(), after],
        None,
    )
    .await?;
    assert_eq!(posts[0], json!({"section":[]}));
    let sent = &posts[1]["list"][0]["list"][0];
    assert_eq!(sent["sections"], json!(["mail.app", "Web"]));
    assert_eq!(sent["internal_Servers"], json!(["Mail", "Web"]));
    Ok(())
}
#[tokio::test]
async fn flow_positions_and_readback() -> Result<()> {
    for (action, on) in [("enable", 1), ("disable", 0)] {
        let (_, posts) = run(
            &format!("flow {action} 1"),
            Json,
            &[rule(1 - on), update(), rule(on)],
            None,
        )
        .await?;
        assert_eq!(posts[0]["list"][0]["list"][0]["enable"], on);
    }
    assert_eq!(
        json_out("flow rm 1", &[rule(1), update(), empty()]).await?,
        json!({"list":[]})
    );
    reject("flow rm 0", &[rule(1)], "no rule 0").await?;
    reject("flow enable 2", &[rule(1)], "no rule 2").await?;
    reject(
        "flow disable 1",
        &[rule(1), update(), rule(1)],
        "rule did not change",
    )
    .await
}
