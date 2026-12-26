use super::*;
use crate::api::net::{NetApi, NetFlowApi, NetLinksApi, NetWifiApi, NetWriteApi, WifiAction};

#[tokio::test]
async fn interface_labels_ignore_case_but_device_names_do_not() {
    let _guard = lock().await;
    let data = json!({"ifaces": [
        {"interface": "eth0", "label": "LAN"},
        {"interface": "eth1", "label": "Backup", "mtu": 9000}
    ]});
    let (mock, c) = connect(vec![reply("network/iface/list", data)]).await;
    assert_eq!(c.net_iface("bACKup").await.unwrap().mtu, 9000);
    assert_eq!(c.net_iface("eth0").await.unwrap().label, "LAN");
    assert!(
        matches!(c.net_iface("ETH0").await, Err(UgosError::NotFound { kind: "interface", name }) if name == "ETH0")
    );
    assert_eq!(mock.ending_with("/network/iface/list").len(), 3);
}

#[tokio::test]
async fn comparison_repeats_query_keys_and_preserves_structured_result() {
    let _guard = lock().await;
    let path = "network/iface/compare_network";
    let result = json!({"same":false,"interfaces":["eth0","eth1"]});
    let (mock, c) = connect(vec![reply(path, json!({"result":result}))]).await;
    assert_eq!(
        c.net_same_network(&["eth0".into(), "eth1".into()])
            .await
            .unwrap(),
        result
    );
    get(&mock, path, &[("ifaces", "eth0"), ("ifaces", "eth1")]);
}

#[tokio::test]
async fn firewall_and_radio_decode_distinct_flag_fields() {
    let _guard = lock().await;
    let firewall = "network/iface/has_firewall";
    let radio = "network/wifi/service_status";
    for (value, expected) in [
        (json!(true), true),
        (json!(-1), true),
        (json!(0), false),
        (json!("0"), false),
        (json!("1"), true),
        (json!(""), false),
        (json!(null), false),
        (json!([]), false),
    ] {
        let data = json!({"status":value,"result":!expected});
        let (mock, c) = connect(vec![reply(firewall, data.clone()), reply(radio, data)]).await;
        assert_eq!(
            c.net_wifi_radio("wlan0").await.unwrap(),
            expected,
            "{value}"
        );
        assert_eq!(c.net_has_firewall("eth1").await.unwrap(), !expected);
        get(&mock, firewall, &[("interface", "eth1")]);
        get(&mock, radio, &[("interface", "wlan0")]);
    }
}

#[tokio::test]
async fn physical_and_virtual_bridges_send_different_member_keys() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![
        reply(
            "network/bridge/create",
            json!({"result":[{"ipaddr":"192.0.2.4"}]}),
        ),
        reply("network/bridge/create_virtual", json!({"result":null})),
        reply("network/bridge/status", json!({"result":2})),
        reply(
            "network/bridge/status_virtual",
            json!({"status":1,"interfaces":["eth1"]}),
        ),
        reply("network/bridge/delete", json!({"result":[]})),
    ])
    .await;
    let members = ["eth1".into(), "eth0".into()];
    assert_eq!(
        c.net_bridge_create(&members).await.unwrap()[0].ipaddr,
        "192.0.2.4"
    );
    assert_eq!(c.net_bridge_create_virtual(&members).await.unwrap(), []);
    assert_eq!(c.net_bridge_status().await.unwrap(), 2);
    let state = c.net_bridge_status_virtual().await.unwrap();
    assert_eq!(state.status, 1);
    assert_eq!(state.interfaces, [json!("eth1")]);
    assert_eq!(c.net_bridge_delete("br0").await.unwrap(), []);
    post(
        &mock,
        "network/bridge/create",
        &json!({"slaves":members,"ipv4":{"protocol":"dhcp","default_gateway":"0"}}),
    );
    post(
        &mock,
        "network/bridge/create_virtual",
        &json!({"interfaces":members}),
    );
    post(&mock, "network/bridge/delete", &json!({"interface":"br0"}));
}

#[tokio::test]
async fn bond_and_interface_writes_return_new_addresses_and_propagate_rejection() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![
        reply(
            "network/bond/create",
            json!({"result":[{"ipaddr":"192.0.2.7"}]}),
        ),
        reply("network/bond/status", json!({"result":-1})),
        rejected("network/bond/delete"),
        reply(
            "network/iface/set",
            json!({"result":[{"ipaddr":"192.0.2.8"}]}),
        ),
    ])
    .await;
    let bond = json!({"mode":1,"slaves":["eth0","eth1"]});
    let iface = json!({"interface":"bond0","ipv4":{"protocol":"dhcp"}});
    assert_eq!(
        c.net_bond_create(&bond).await.unwrap()[0].ipaddr,
        "192.0.2.7"
    );
    assert_eq!(c.net_bond_status().await.unwrap(), -1);
    assert_eq!(
        c.net_iface_set(&iface).await.unwrap()[0].ipaddr,
        "192.0.2.8"
    );
    assert!(matches!(
        c.net_bond_delete("bond0").await,
        Err(UgosError::Api { code: 4999, .. })
    ));
    post(&mock, "network/bond/create", &bond);
    post(&mock, "network/iface/set", &iface);
    post(&mock, "network/bond/delete", &json!({"interface":"bond0"}));
}

#[tokio::test]
async fn wifi_rescan_inverts_cache_and_disconnected_status_is_none() {
    let _guard = lock().await;
    let path = "network/wifi/list";
    let (mock, c) = connect(vec![
        reply(
            path,
            json!({"ssid_list":[{"ssid":"test"}],"saved_list":null}),
        ),
        reply("network/wifi/status", json!({"connection":null})),
    ])
    .await;
    for rescan in [false, true] {
        let list = c.net_wifi_list("wlan0", rescan).await.unwrap();
        assert_eq!(list.ssid_list[0].ssid, "test");
        assert_eq!(list.saved_list, []);
    }
    let hits = mock.ending_with(path);
    assert_eq!(hits.len(), 2);
    for (hit, cache) in hits.iter().zip(["1", "0"]) {
        assert_eq!(hit.method, "GET");
        assert_eq!(
            params(hit),
            [
                ("interface".into(), "wlan0".into()),
                ("from_cache".into(), cache.into())
            ]
        );
    }
    assert!(c.net_wifi_status("wlan0").await.unwrap().is_none());
    get(&mock, "network/wifi/status", &[("interface", "wlan0")]);
}

#[tokio::test]
async fn radio_toggles_are_gets_but_profile_actions_post_json() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![reply(
        "network/wifi/connection",
        json!({"status":3,"ssid":"demo"}),
    )])
    .await;
    let body = json!({"interface":"wlan1","ssid":"demo"});
    c.net_wifi_radio_set("wlan1", true).await.unwrap();
    assert_eq!(c.net_wifi_connect(&body).await.unwrap().status, 3);
    post(&mock, "network/wifi/connection", &body);
    for (action, path) in [
        (WifiAction::Switch, "network/wifi/switching"),
        (WifiAction::Edit, "network/wifi/conn_editor"),
        (WifiAction::Forget, "network/wifi/delete"),
    ] {
        c.net_wifi_post(action, &body).await.unwrap();
        post(&mock, path, &body);
    }
    c.net_wifi_radio_set("wlan1", false).await.unwrap();
    get(
        &mock,
        "network/wifi/service_start",
        &[("interface", "wlan1")],
    );
    get(
        &mock,
        "network/wifi/service_stop",
        &[("interface", "wlan1")],
    );
}

#[tokio::test]
async fn flow_write_omits_read_only_version_and_normalizes_null_rules() {
    let _guard = lock().await;
    let (mock, c) = connect(vec![
        reply(
            "network/flow/get",
            json!({"ver":12,"list":[{"interface":"eth0","label":"LAN","list":null}]}),
        ),
        reply(
            "network/flow/application",
            json!({"list":[{"section":"web","ports":"443"}]}),
        ),
    ])
    .await;
    let flow = c.net_flow().await.unwrap();
    assert_eq!(flow.ver, 12);
    assert_eq!(flow.list[0].list, []);
    c.net_flow_set(&flow).await.unwrap();
    post(
        &mock,
        "network/flow/set",
        &json!({"list":[{"interface":"eth0","label":"LAN","list":[]}]}),
    );
    let services = c
        .net_flow_services(&["web".into(), "other".into()])
        .await
        .unwrap();
    assert_eq!(services[0].ports, "443");
    post(
        &mock,
        "network/flow/application",
        &json!({"section":["web","other"]}),
    );
}
