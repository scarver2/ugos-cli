use super::{Rpc, Value, json, target};

#[tokio::test]
async fn decoding_errors_are_mcp_tool_errors() {
    let mut rpc = Rpc::start(vec![target("lab", 0)]).await;
    for (name, args, why) in [
        ("ugos_share_show", json!({}), "missing field `share`"),
        (
            "ugos_user_delete",
            json!({"name":"alice"}),
            "missing field `account`",
        ),
        ("ugos_disk_smart", json!({}), "missing field `name`"),
        (
            "ugos_network_create",
            json!({"name":"test","net_type":"bridge"}),
            "missing field `interface`",
        ),
        (
            "ugos_net_bridge_create",
            json!({"ports":"eth0"}),
            "expected a sequence",
        ),
        (
            "ugos_net_flow_remove",
            json!({"position":-1}),
            "expected usize",
        ),
        (
            "ugos_hw_led_brightness",
            json!({"days":[1],"percent":false}),
            "expected i64",
        ),
        (
            "ugos_system_reboot",
            json!({"force":"yes"}),
            "expected a boolean",
        ),
        (
            "ugos_san_setting_set",
            json!({"chap":{"user":"test"}}),
            "missing field `mode`",
        ),
        (
            "ugos_version_calendar",
            json!({"year":2025}),
            "missing field `month`",
        ),
        (
            "ugos_recycle_delete",
            json!({"paths":[false]}),
            "expected a string",
        ),
        (
            "ugos_user_quota_set",
            json!({"account":"alice","volume":"one"}),
            "missing field `limit`",
        ),
        (
            "ugos_docker_batch",
            json!({"ids":["one"]}),
            "missing field `action`",
        ),
        ("ugos_time_show", json!({"target":42}), "expected a string"),
    ] {
        let reply = rpc.call(name, args).await;
        let result = &reply["result"];
        assert_eq!(result["isError"], true, "{name}: {reply}");
        let msg = result["content"][0]["text"].as_str().unwrap();
        assert!(
            msg.starts_with("failed to deserialize parameters: ") && msg.contains(why),
            "{name}: {msg}"
        );
    }
}

#[tokio::test]
async fn nested_specs_fail_before_selecting_a_target() {
    let mut rpc = Rpc::start(vec![target("lab", 0)]).await;
    for (name, spec, reason) in [
        (
            "ugos_network_update",
            json!({}),
            "missing field `networkUUID`",
        ),
        (
            "ugos_docker_create",
            json!({"imageName":42}),
            "invalid type: integer `42`, expected a string",
        ),
    ] {
        assert_eq!(
            rpc.text(name, json!({"target":"absent","spec":spec})).await,
            format!("error parsing spec: {reason}")
        );
    }
}

#[tokio::test]
async fn destructive_operations_require_consent_by_default() {
    let mut rpc = Rpc::start(vec![target("lab", 0)]).await;
    for (name, args, reason) in [
        ("ugos_system_reboot", json!({}), "this restarts the NAS"),
        (
            "ugos_system_poweroff",
            json!({"force":false}),
            "this powers the NAS off",
        ),
        (
            "ugos_backup_reset_network",
            json!({}),
            "resetting the network may give the NAS another address and ends this session",
        ),
        (
            "ugos_backup_reset_factory",
            json!({}),
            "a factory reset deletes the data and the configuration of the NAS for good",
        ),
        (
            "ugos_smb_cache_clear",
            json!({}),
            "clearing the SMB cache restarts the network service",
        ),
        (
            "ugos_recycle_empty",
            json!({"root":"personal"}),
            "emptying a recycle bin deletes what is in it for good",
        ),
        (
            "ugos_recycle_delete",
            json!({"paths":["/media/#recycle/photo"]}),
            "deleting from a recycle bin cannot be undone",
        ),
    ] {
        assert_eq!(
            rpc.text(name, args).await,
            format!(
                "refused: {reason}. Ask the user; repeat the call with force set only if they agree."
            ),
            "{name}"
        );
    }
}

async fn invalid(rows: &[(&str, Value, &str)]) {
    let mut rpc = Rpc::start(vec![target("lab", 0)]).await;
    for (name, args, reason) in rows {
        assert_eq!(
            rpc.text(name, args.clone()).await,
            format!("error: {reason}"),
            "{name}"
        );
    }
}

#[tokio::test]
async fn conflicting_access_and_storage_options() {
    invalid(&[
        (
            "ugos_share_update",
            json!({"share":"media","quota":"1G","no_quota":true}),
            "give a quota or no_quota, not both",
        ),
        (
            "ugos_user_update",
            json!({"account":"alice","disable":true,"enable":true}),
            "give one of expires, disable and enable",
        ),
        (
            "ugos_user_update",
            json!({"account":"alice","role":"owner"}),
            "the role is admin or user",
        ),
        (
            "ugos_user_create",
            json!({"name":"bob","password":"fake","role":"owner"}),
            "the role is admin or user",
        ),
        (
            "ugos_user_avatar",
            json!({"account":"alice"}),
            "give builtin or file",
        ),
        (
            "ugos_group_permit",
            json!({"name":"staff","shares":{"media":"owner"}}),
            "the level is none, read, write or inherit",
        ),
        (
            "ugos_san_setting_set",
            json!({"chap":{"mode":"unknown"}}),
            "the CHAP mode is off, one_way or mutual here",
        ),
        (
            "ugos_san_target_create",
            json!({"name":"test","lun":"data","chap":{"mode":"one_way","user":"guest"}}),
            "password is needed",
        ),
        (
            "ugos_recycle_ls",
            json!({"root":"public"}),
            "the root is personal, common or users",
        ),
        ("ugos_recycle_plan_remove", json!({}), "name the plan: id"),
        (
            "ugos_version_folders",
            json!({"kind":"team"}),
            "the kind is share, user or domain",
        ),
        (
            "ugos_version_copy",
            json!({"path":"/a","version":"1","to":"/b","clash":"replace"}),
            "clash is skip, overwrite or keep_both",
        ),
        (
            "ugos_logcenter_archive_add",
            json!({}),
            "name the .ulog file: path",
        ),
        (
            "ugos_logcenter_archive_open",
            json!({}),
            "name the archive: id",
        ),
        (
            "ugos_logcenter_archive_remove",
            json!({}),
            "name the archive: id",
        ),
        (
            "ugos_logcenter_clear",
            json!({}),
            "give all, older_than_days or before",
        ),
    ])
    .await;
}

#[tokio::test]
async fn hardware_and_network_option_checks() {
    invalid(&[
        (
            "ugos_hw_cpu_set",
            json!({"mode":"turbo"}),
            "the CPU mode is high, balanced or save",
        ),
        (
            "ugos_hw_fan_set",
            json!({"mode":"silent"}),
            "the fan mode is quiet, auto or full",
        ),
        (
            "ugos_hw_gpu_mode",
            json!({"gpu":"0","mode":"auto"}),
            "the GPU mode is nas or vfio",
        ),
        ("ugos_hw_screen_set", json!({}), "nothing to change"),
        (
            "ugos_hw_schedule_add",
            json!({"days":"mon","time":"09:00","action":"restart"}),
            "the action is on or off",
        ),
        (
            "ugos_hw_ups_set",
            json!({}),
            "give one of usb, snmp and network",
        ),
        (
            "ugos_time_set",
            json!({"server":"127.0.0.1","manual_utc":"2025-01-01"}),
            "give a server or a manual time, not both",
        ),
        (
            "ugos_index_pause",
            json!({"hours":3}),
            "the thumbnail service pauses for 1, 2 or 5 hours",
        ),
        (
            "ugos_net_wifi_radio",
            json!({"iface":"wlan0"}),
            "give on as true or false",
        ),
        (
            "ugos_net_wifi_forget",
            json!({"iface":"wlan0"}),
            "give the network name (ssid)",
        ),
        (
            "ugos_net_wifi_edit",
            json!({"iface":"wlan0"}),
            "give the network name (ssid)",
        ),
        (
            "ugos_net_wifi_connect",
            json!({"iface":"wlan0"}),
            "give the network name (ssid)",
        ),
        (
            "ugos_net_flow_add",
            json!({"interface":"eth0","max_rate":100}),
            "give all_ports, ports or services",
        ),
        (
            "ugos_net_flow_enable",
            json!({"position":1}),
            "give on as true or false",
        ),
        (
            "ugos_fileservice_status",
            json!({"service":"smtp"}),
            r#""smtp" is no file service: smb, ftp, nfs, rsync or webdav"#,
        ),
    ])
    .await;
}
