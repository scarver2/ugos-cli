//! Each row supplies the tool's required arguments. Both errors must come
//! from target selection, before any resource lookup or mutation.
use super::{Rpc, Value, json, target};

async fn check(rows: &[(&str, Value)]) {
    let mut rpc = Rpc::start(vec![target("east", 0), target("west", 0)]).await;
    for (name, args) in rows {
        let mut args = args.clone();
        assert_eq!(
            rpc.text(name, args.clone()).await,
            "multiple targets configured, specify one of: east, west",
            "{name}"
        );
        args["target"] = json!("absent");
        assert_eq!(
            rpc.text(name, args).await,
            "unknown target 'absent', available: east, west",
            "{name}"
        );
    }
}

#[tokio::test]
async fn inventory() {
    check(&[
        ("ugos_network_update", json!({"spec":super::network_spec()})),
        ("ugos_network_list", json!({})),
        ("ugos_network_show", json!({"name":"archive"})),
        ("ugos_storage_list", json!({})),
        ("ugos_image_list", json!({})),
        ("ugos_host_info", json!({})),
        ("ugos_doctor", json!({})),
        ("ugos_usb_list", json!({"vm":"guest"})),
        ("ugos_image_delete", json!({"file_name":"test.iso","image_name":"test"})),
        ("ugos_image_usage", json!({"name":"archive"})),
        ("ugos_storage_usage", json!({"name":"archive","uuid":"vol-1"})),
        ("ugos_storage_add", json!({"name":"archive","uuid":"vol-1"})),
        ("ugos_storage_delete", json!({"name":"archive","uuid":"vol-1"})),
        ("ugos_network_delete", json!({"name":"archive"})),
        ("ugos_vnc_list", json!({"vm":"guest"})),
        ("ugos_vnc_generate", json!({"vm":"guest"})),
        ("ugos_log_search", json!({})),
        ("ugos_log_operators", json!({})),
        ("ugos_ova_export", json!({"vm":"guest","storage_name":"archive","storage_uuid":"vol-1","ova_path":"/media/test.ova"})),
        ("ugos_ova_parse", json!({"ova_path":"/media/test.ova"})),
        ("ugos_network_create", json!({"name":"archive","net_type":"bridge","interface":"eth0"})),
        ("ugos_smb_status", json!({})),
        ("ugos_pool_list", json!({})),
        ("ugos_pool_show", json!({"name":"archive"})),
        ("ugos_volume_list", json!({})),
        ("ugos_volume_show", json!({"name":"archive"})),
        ("ugos_disk_list", json!({})),
        ("ugos_disk_show", json!({"name":"archive"})),
        ("ugos_disk_smart", json!({"name":"archive"})),
        ("ugos_disk_history", json!({"name":"archive"})),
        ("ugos_disk_plans", json!({})),
    ]).await;
}

#[tokio::test]
async fn docker() {
    check(&[
        ("ugos_docker_overview", json!({})),
        ("ugos_docker_status", json!({})),
        ("ugos_docker_ps", json!({})),
        ("ugos_docker_start", json!({"id":"abc"})),
        (
            "ugos_docker_create",
            json!({"spec":{"imageName":"local","containerName":"lab"}}),
        ),
        ("ugos_docker_show", json!({"id":"abc"})),
        ("ugos_docker_stop", json!({"id":"abc"})),
        ("ugos_docker_restart", json!({"id":"abc"})),
        ("ugos_docker_rm", json!({"id":"abc"})),
        ("ugos_docker_images", json!({})),
        ("ugos_docker_search", json!({"name":"archive"})),
        ("ugos_docker_pull", json!({"image":"local"})),
        ("ugos_docker_mirrors", json!({})),
        ("ugos_docker_logs", json!({"id":"abc"})),
        ("ugos_docker_oplog", json!({})),
        ("ugos_docker_oplog_users", json!({})),
        ("ugos_docker_network_ls", json!({})),
        ("ugos_docker_network_check", json!({})),
        ("ugos_docker_network_show", json!({"name":"archive"})),
        ("ugos_docker_updates", json!({})),
        ("ugos_docker_updates_set", json!({})),
        ("ugos_docker_project_logs", json!({"name":"archive"})),
        ("ugos_docker_exec", json!({"id":"abc","command":"true"})),
        ("ugos_docker_terminals", json!({"id":"abc"})),
        (
            "ugos_docker_terminal_rm",
            json!({"id":"abc","uuid":"vol-1"}),
        ),
        ("ugos_docker_clone", json!({"id":"abc","name":"archive"})),
        ("ugos_docker_batch", json!({"ids":["abc"],"action":"stop"})),
        (
            "ugos_docker_image_export",
            json!({"id":"abc","path":"/media/test"}),
        ),
        (
            "ugos_docker_image_load_url",
            json!({"source":"http://127.0.0.1/image.tar"}),
        ),
        (
            "ugos_docker_image_load_path",
            json!({"source":"/media/archive"}),
        ),
        ("ugos_docker_import", json!({"image":"local"})),
        (
            "ugos_docker_mirror_add",
            json!({"alias":"mirror","address":"127.0.0.1"}),
        ),
        ("ugos_docker_mirror_delete", json!({"id":1})),
        ("ugos_docker_mirror_switch", json!({"id":1})),
        ("ugos_docker_compose", json!({"project":"demo"})),
        ("ugos_docker_proxy_get", json!({})),
        ("ugos_docker_proxy_set", json!({"proxy":{}})),
    ])
    .await;
}

#[tokio::test]
async fn project() {
    check(&[
        ("ugos_project_list", json!({})),
        ("ugos_project_show", json!({"name":"archive"})),
        (
            "ugos_project_create",
            json!({"name":"archive","path":"/media/test","content":"content"}),
        ),
        ("ugos_project_start", json!({"name":"archive"})),
        ("ugos_project_stop", json!({"name":"archive"})),
        ("ugos_project_restart", json!({"name":"archive"})),
        ("ugos_project_remove", json!({"name":"archive"})),
    ])
    .await;
}

#[tokio::test]
async fn share() {
    check(&[
        ("ugos_share_list", json!({})),
        ("ugos_share_show", json!({"share":"media"})),
        ("ugos_share_acl_show", json!({"share":"media"})),
        ("ugos_share_create", json!({"name":"archive"})),
        ("ugos_share_update", json!({"share":"media"})),
        (
            "ugos_share_acl_set",
            json!({"share":"media","rules":["user:alice=read"]}),
        ),
        ("ugos_share_delete", json!({"share":"media"})),
    ])
    .await;
}

#[tokio::test]
async fn user() {
    check(&[
        ("ugos_user_list", json!({})),
        ("ugos_user_show", json!({"account":"alice"})),
        ("ugos_user_update", json!({"account":"alice"})),
        ("ugos_user_delete", json!({"account":"alice"})),
        (
            "ugos_user_create",
            json!({"name":"archive","password":"fake"}),
        ),
        ("ugos_user_permissions", json!({"name":"archive"})),
        ("ugos_user_permit", json!({"name":"archive","shares":{}})),
        ("ugos_user_quota", json!({"name":"archive"})),
        (
            "ugos_user_quota_set",
            json!({"account":"alice","volume":"volume1","limit":"2G"}),
        ),
        ("ugos_user_password_rules", json!({})),
        ("ugos_user_password_expiry", json!({})),
        ("ugos_user_password_changed", json!({"account":"alice"})),
        ("ugos_user_otp_disable", json!({"account":"alice"})),
        ("ugos_user_otp_status", json!({})),
        (
            "ugos_user_otp_enable",
            json!({"secret_file":"/synthetic/key"}),
        ),
        ("ugos_user_avatars", json!({})),
        ("ugos_user_avatar", json!({"account":"alice"})),
        ("ugos_user_import", json!({"file":"/synthetic/test"})),
        ("ugos_user_invite", json!({"action":"status"})),
    ])
    .await;
}

#[tokio::test]
async fn group() {
    check(&[
        ("ugos_group_list", json!({})),
        ("ugos_group_create", json!({"name":"archive"})),
        ("ugos_group_edit", json!({"group":"editors"})),
        ("ugos_group_delete", json!({"group":"editors"})),
        ("ugos_group_permissions", json!({"name":"archive"})),
        ("ugos_group_permit", json!({"name":"archive","shares":{}})),
    ])
    .await;
}

#[tokio::test]
async fn net() {
    check(&[
        ("ugos_net_list", json!({})),
        ("ugos_net_show", json!({"name":"archive"})),
        ("ugos_net_general", json!({})),
        ("ugos_net_set", json!({"name":"archive"})),
        ("ugos_net_dns_set", json!({})),
        ("ugos_net_gateway_order", json!({"ifaces":["eth0"]})),
        ("ugos_net_proxy_set", json!({})),
        ("ugos_net_bond_candidates", json!({})),
        ("ugos_net_bond_create", json!({"ports":["eth0","eth1"]})),
        ("ugos_net_bond_delete", json!({"name":"archive"})),
        ("ugos_net_bridge_candidates", json!({})),
        ("ugos_net_bridge_create", json!({"ports":["eth0","eth1"]})),
        (
            "ugos_net_bridge_create_virtual",
            json!({"ports":["eth0","eth1"]}),
        ),
        ("ugos_net_bridge_delete", json!({"name":"archive"})),
        ("ugos_net_wifi_status", json!({"iface":"eth0"})),
        ("ugos_net_wifi_radio", json!({"iface":"eth0"})),
        ("ugos_net_wifi_list", json!({"iface":"eth0"})),
        ("ugos_net_wifi_connect", json!({"iface":"eth0"})),
        ("ugos_net_wifi_forget", json!({"iface":"eth0"})),
        ("ugos_net_wifi_edit", json!({"iface":"eth0"})),
        ("ugos_net_flow_list", json!({})),
        ("ugos_net_flow_services", json!({})),
        (
            "ugos_net_flow_add",
            json!({"interface":"eth0","max_rate":1}),
        ),
        ("ugos_net_flow_remove", json!({"position":1})),
        ("ugos_net_flow_enable", json!({"position":1})),
    ])
    .await;
}

#[tokio::test]
async fn hw() {
    check(&[
        ("ugos_hw_buzzer", json!({})),
        ("ugos_hw_buzzer_alarms", json!({})),
        ("ugos_hw_buzzer_set", json!({})),
        ("ugos_hw_cpu", json!({})),
        ("ugos_hw_cpu_set", json!({"mode":"auto"})),
        ("ugos_hw_fan", json!({})),
        ("ugos_hw_fan_set", json!({"mode":"auto"})),
        ("ugos_hw_fan_curve", json!({"sys":[1,2],"cpu":[1,2]})),
        ("ugos_hw_led", json!({})),
        ("ugos_hw_led_on", json!({})),
        ("ugos_hw_led_off", json!({})),
        ("ugos_hw_led_brightness", json!({"days":[1,2],"percent":1})),
        ("ugos_hw_screen", json!({})),
        ("ugos_hw_screen_wallpapers", json!({})),
        ("ugos_hw_screen_set", json!({})),
        ("ugos_hw_zram", json!({})),
        ("ugos_hw_zram_on", json!({})),
        ("ugos_hw_zram_off", json!({})),
        ("ugos_hw_power", json!({})),
        ("ugos_hw_power_set", json!({})),
        (
            "ugos_hw_schedule_add",
            json!({"days":"mon","time":"12:00","action":"on"}),
        ),
        ("ugos_hw_schedule_remove", json!({"position":1})),
        ("ugos_hw_ups", json!({})),
        ("ugos_hw_ups_set", json!({})),
        ("ugos_hw_ups_disconnect", json!({})),
        ("ugos_hw_ups_check", json!({"name":"archive"})),
        ("ugos_hw_ups_mibs", json!({})),
        ("ugos_hw_ups_firmware", json!({})),
        ("ugos_hw_gpu", json!({})),
        ("ugos_hw_gpu_mode", json!({"gpu":"gpu","mode":"auto"})),
    ])
    .await;
}

#[tokio::test]
async fn settings() {
    check(&[
        ("ugos_time_show", json!({})),
        ("ugos_time_zones", json!({})),
        ("ugos_time_set", json!({})),
        ("ugos_time_servers", json!({})),
        ("ugos_time_server_add", json!({"name":"archive"})),
        ("ugos_time_server_remove", json!({"name":"archive"})),
        ("ugos_lang_show", json!({})),
        ("ugos_lang_list", json!({})),
        ("ugos_lang_set", json!({"name":"archive"})),
        ("ugos_terminal_show", json!({})),
        ("ugos_terminal_set", json!({})),
        ("ugos_smb_discovery", json!({})),
        ("ugos_smb_cache_clear", json!({})),
        ("ugos_index_status", json!({})),
        ("ugos_index_ranges", json!({})),
        ("ugos_index_pause", json!({"hours":1})),
        ("ugos_index_resume", json!({})),
        ("ugos_index_regenerate", json!({})),
        ("ugos_syslog", json!({})),
    ])
    .await;
}

#[tokio::test]
async fn system() {
    check(&[
        ("ugos_system_hostname_set", json!({"name":"archive"})),
        ("ugos_system_finder", json!({})),
        ("ugos_system_finder_set", json!({})),
        ("ugos_system_about", json!({})),
        ("ugos_system_capacity", json!({})),
        ("ugos_system_ports", json!({})),
        ("ugos_system_reboot", json!({})),
        ("ugos_system_poweroff", json!({})),
    ])
    .await;
}

#[tokio::test]
async fn fileservice() {
    check(&[
        ("ugos_fileservice_status", json!({"service":"nfs"})),
        ("ugos_fileservice_start", json!({"service":"nfs"})),
        ("ugos_fileservice_set", json!({"service":"nfs"})),
        ("ugos_fileservice_stop", json!({"service":"nfs"})),
    ])
    .await;
}

#[tokio::test]
async fn update() {
    check(&[
        ("ugos_update_status", json!({})),
        ("ugos_update_config", json!({})),
        ("ugos_update_install", json!({})),
        ("ugos_update_upload", json!({"file":"/synthetic/test"})),
        ("ugos_update_progress", json!({})),
        ("ugos_update_key", json!({"file":"/synthetic/test"})),
        ("ugos_update_clean", json!({})),
    ])
    .await;
}

#[tokio::test]
async fn backup() {
    check(&[
        ("ugos_backup_save", json!({"file":"/synthetic/test"})),
        ("ugos_backup_info", json!({})),
        ("ugos_backup_services", json!({})),
        (
            "ugos_backup_restore",
            json!({"file":"/synthetic/test","services":["nfs"]}),
        ),
        ("ugos_backup_progress", json!({})),
        ("ugos_backup_reset_network", json!({})),
        ("ugos_backup_reset_factory", json!({})),
    ])
    .await;
}

#[tokio::test]
async fn san() {
    check(&[
        ("ugos_san_setting", json!({})),
        ("ugos_san_setting_set", json!({})),
        ("ugos_san_target_list", json!({})),
        ("ugos_san_target_show", json!({"name":"archive"})),
        ("ugos_san_target_predict", json!({})),
        ("ugos_san_target_connections", json!({})),
        (
            "ugos_san_target_create",
            json!({"name":"archive","lun":"lun"}),
        ),
        ("ugos_san_target_edit", json!({"name":"archive"})),
        ("ugos_san_target_enable", json!({"name":"archive"})),
        ("ugos_san_target_disable", json!({})),
        ("ugos_san_target_delete", json!({"name":"archive"})),
        ("ugos_san_lun_list", json!({})),
        ("ugos_san_lun_show", json!({"name":"archive"})),
        (
            "ugos_san_lun_create",
            json!({"name":"archive","size":"1G","volume":"volume1"}),
        ),
        ("ugos_san_lun_edit", json!({"name":"archive"})),
        ("ugos_san_lun_delete", json!({"name":"archive"})),
        ("ugos_san_group_list", json!({})),
        (
            "ugos_san_group_create",
            json!({"name":"archive","iqns":["iqn.2025-01.test:lab"]}),
        ),
        ("ugos_san_group_edit", json!({"name":"archive"})),
        ("ugos_san_group_delete", json!({"name":"archive"})),
    ])
    .await;
}

#[tokio::test]
async fn recycle() {
    check(&[
        ("ugos_recycle_status", json!({})),
        ("ugos_recycle_config", json!({})),
        ("ugos_recycle_list", json!({})),
        ("ugos_recycle_enable", json!({"name":"archive"})),
        ("ugos_recycle_disable", json!({"name":"archive"})),
        ("ugos_recycle_ls", json!({})),
        ("ugos_recycle_restore", json!({})),
        ("ugos_recycle_empty", json!({})),
        ("ugos_recycle_delete", json!({})),
        ("ugos_recycle_plan_list", json!({})),
        ("ugos_recycle_plan_choices", json!({})),
        ("ugos_recycle_plan_add", json!({})),
        ("ugos_recycle_plan_edit", json!({})),
        ("ugos_recycle_plan_remove", json!({})),
    ])
    .await;
}

#[tokio::test]
async fn version() {
    check(&[
        ("ugos_version_folders", json!({})),
        ("ugos_version_set", json!({"name":"archive"})),
        ("ugos_version_status", json!({})),
        ("ugos_version_ls", json!({"path":"/media/test"})),
        ("ugos_version_history", json!({"path":"/media/test"})),
        (
            "ugos_version_copy",
            json!({"path":"/media/test","version":"v1","to":"/media/copy"}),
        ),
        (
            "ugos_version_restore_deleted",
            json!({"paths":["/media/photo"]}),
        ),
        (
            "ugos_version_clear_deleted",
            json!({"paths":["/media/photo"]}),
        ),
        ("ugos_version_calendar", json!({"year":2025,"month":1})),
    ])
    .await;
}

#[tokio::test]
async fn logcenter() {
    check(&[
        ("ugos_logcenter_modules", json!({})),
        ("ugos_logcenter_archive_show", json!({})),
        ("ugos_logcenter_archive_set", json!({})),
        ("ugos_logcenter_archive_records", json!({})),
        ("ugos_logcenter_archive_files", json!({})),
        ("ugos_logcenter_archive_add", json!({})),
        ("ugos_logcenter_archive_open", json!({})),
        ("ugos_logcenter_archive_remove", json!({})),
        ("ugos_logcenter_notify_show", json!({})),
        ("ugos_logcenter_notify_set", json!({})),
        ("ugos_logcenter_notify_records", json!({})),
        ("ugos_logcenter_filemgr", json!({})),
        ("ugos_logcenter_clear", json!({})),
        ("ugos_logcenter_export", json!({"file":"/synthetic/test"})),
    ])
    .await;
}
