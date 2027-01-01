//! The public session constructor speaks HTTPS only. Use Python's standard
//! library and an ephemeral OpenSSL certificate so the crate needs no new
//! dependencies. Each stdin line authorizes exactly one fixture GET.
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::time::timeout;

use super::{Rpc, Value, json, target};

const FIXTURE: &str = r"
import http.server, json, socketserver, ssl, subprocess, sys, tempfile

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != '/ugreen/' + path:
            self.send_error(404, 'unexpected fixture path')
            print('expected', path, 'got', self.path, file=sys.stderr)
            return
        body = json.dumps(response).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
with tempfile.TemporaryDirectory() as folder:
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes',
                    '-days','1','-subj','/CN=localhost','-keyout','key','-out','cert'],
                   cwd=folder, check=True, stderr=subprocess.PIPE)
    ctx.load_cert_chain(folder + '/cert', folder + '/key')

with socketserver.TCPServer(('127.0.0.1', 0), Handler) as server:
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(server.server_address[1], flush=True)
    for line in sys.stdin:
        path, response = json.loads(line)
        server.handle_request()
";

struct Fixture {
    child: Child,
    rpc: Rpc,
}

impl Fixture {
    async fn start() -> Self {
        let mut child = Command::new("python3")
            .args(["-I", "-B", "-c", FIXTURE])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        let port = timeout(Duration::from_secs(15), output.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let rpc = Rpc::start(vec![target("lab", port.parse().unwrap())]).await;
        Self { child, rpc }
    }

    async fn respond(&mut self, endpoint: &str, response: Value) {
        let path = match endpoint.split_once('?') {
            Some((base, query)) => format!("{base}?token=fixture-token&{query}"),
            None => format!("{endpoint}?token=fixture-token"),
        };
        let line = json!([path, response]);
        self.child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
    }

    async fn get(&mut self, endpoint: &str, data: Value) {
        self.respond(endpoint, json!({"code":200,"msg":"ok","data":data}))
            .await;
    }

    async fn expect(&mut self, name: &str, args: Value, expected: Value) {
        let text = self.rpc.text(name, args).await;
        assert_eq!(
            serde_json::from_str::<Value>(&text).ok(),
            Some(expected),
            "{name}: {text}"
        );
    }

    async fn finish(mut self) {
        drop(self.child.stdin.take());
        assert!(
            timeout(Duration::from_secs(5), self.child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }
}

#[tokio::test]
async fn settings_and_discovery_need_no_connection() {
    let mut rpc = Rpc::start(vec![target("lab", 0), target("spare", 0)]).await;
    let list = rpc.text("ugos_target_list", json!({})).await;
    assert_eq!(
        serde_json::from_str::<Value>(&list).unwrap(),
        json!([
            {"name":"lab","host":"127.0.0.1","port":0},
            {"name":"spare","host":"127.0.0.1","port":0}
        ])
    );
    let settings = rpc
        .text("ugos_fileservice_settings", json!({"service":"nfs"}))
        .await;
    let fields: Value = serde_json::from_str(&settings).unwrap();
    assert_eq!(fields[0]["setting"], "protocol");
    assert_eq!(fields[0]["takes"], r#"Word(["NFSv3"])"#);
    assert_eq!(fields[2]["setting"], "statd-port");
    assert_eq!(fields[2]["takes"], "Int(1, 65535)");
}

#[tokio::test]
async fn hardware_and_clock_reads() {
    let mut f = Fixture::start().await;
    for (name, path, wire, expected) in [
        (
            "ugos_hw_buzzer",
            "v1/hardware/buzzer/config",
            json!({"fan_fault":1}),
            json!({"fan_fault":1,"cache_exception":0,"system_shutdown":0,"temperature_too_high":0}),
        ),
        (
            "ugos_hw_buzzer_alarms",
            "v1/hardware/buzzer/testBuzzer",
            json!({"result":["fan","temp"]}),
            json!(["fan", "temp"]),
        ),
        (
            "ugos_hw_cpu",
            "v1/hardware/cpu/config",
            json!({"frequency":2,"isSupport":1,"extra":99}),
            json!({"frequency":2,"isSupport":1}),
        ),
        (
            "ugos_hw_zram",
            "v1/hardware/zram/config",
            json!({"enable":true}),
            json!(true),
        ),
        (
            "ugos_hw_screen_wallpapers",
            "v1/hardware/ledscreen/wallpaperlist",
            json!({"list":["dawn",null,"night"]}),
            json!(["dawn", "night"]),
        ),
        (
            "ugos_hw_ups_mibs",
            "v1/hardware/ups/snmp/mibs",
            json!({"result":["ietf",1]}),
            json!(["ietf"]),
        ),
        (
            "ugos_time_servers",
            "v1/time/server",
            json!({"result":["127.0.0.1"]}),
            json!(["127.0.0.1"]),
        ),
        (
            "ugos_lang_show",
            "v1/language/global",
            json!({"result":"fr-FR"}),
            json!("fr-FR"),
        ),
        (
            "ugos_lang_list",
            "v1/language/list",
            json!({"result":[{"key":"fr-FR","name":"Français"}]}),
            json!([{"key":"fr-FR","name":"Français"}]),
        ),
        (
            "ugos_system_finder",
            "v1/sysinfo/finder/get",
            json!({"web_find":1}),
            json!({"web_find":1,"improvement_enable":0}),
        ),
    ] {
        f.get(path, wire).await;
        f.expect(name, json!({}), expected).await;
    }
    let zones = json!([{"nameInTZDB":"UTC","uistring":"Universal"}]);
    let clock = json!({"timezone":"UTC","time":123,"time_show":"","time_set_type":0,"time_server":"127.0.0.1","time_format":"24","date_format":"YYYY-MM-DD","zoneList":zones});
    f.get("v1/time/config", clock.clone()).await;
    f.expect("ugos_time_show", json!({"target":"LAB"}), clock.clone())
        .await;
    f.get("v1/time/config", clock.clone()).await;
    f.expect("ugos_time_zones", json!({"target":"127.0.0.1"}), zones)
        .await;
    f.get("v1/time/config", clock).await;
    assert_eq!(
        f.rpc
            .text("ugos_time_set", json!({"timezone":"Mars"}))
            .await,
        "error: 'Mars' is not a time zone of this NAS"
    );
    f.get("v1/hardware/cpu/config", json!({"isSupport":0}))
        .await;
    assert_eq!(
        f.rpc
            .text("ugos_hw_cpu_set", json!({"mode":"balanced"}))
            .await,
        "error: this model has no CPU mode setting"
    );
    f.finish().await;
}

#[tokio::test]
async fn account_lookup_and_policy() {
    let mut f = Fixture::start().await;
    let users = json!({"list":[{"uid":101,"username":"bob","email_encrypted":"fixture-private","groups":null}]});
    let bob = json!({"uid":101,"username":"bob","description":"","email":"","account_type":0,
        "disabled":false,"role":"","groups":[],"expire_time":0,"expire_date":"","is_expired":false,
        "enable_home_dir":false,"deny_change_pwd":false,"dir_quota":0,"unit":0});
    f.get("v1/user/list", users.clone()).await;
    f.expect("ugos_user_list", json!({}), json!([bob])).await;
    f.get("v1/user/list", users.clone()).await;
    f.expect("ugos_user_show", json!({"account":"101"}), bob)
        .await;
    f.get("v1/user/list", users.clone()).await;
    assert_eq!(
        f.rpc
            .text("ugos_user_show", json!({"account":"missing"}))
            .await,
        "error: user not found: missing"
    );
    f.get("v1/user/list", users).await;
    assert_eq!(
        f.rpc
            .text(
                "ugos_user_quota_set",
                json!({"account":"bob","volume":"one","limit":"1.5G"})
            )
            .await,
        "error: a limit is a whole number of M, G or T, or none"
    );
    f.get("v1/user/headpic/list", json!({"list":["owl.png"]}))
        .await;
    f.expect("ugos_user_avatars", json!({}), json!(["owl.png"]))
        .await;
    f.get(
        "v1/user/config/global",
        json!({"min_length":12,"must_contain_num":true}),
    )
    .await;
    f.expect("ugos_user_password_rules",json!({}),json!({"min_length":12,"disable_contain_key":false,"disable_common_pwd":false,"must_contain_case":false,"must_contain_num":true,"must_contain_special_char":false})).await;
    f.get(
        "v1/user/config/password",
        json!({"enable":true,"max_days":90,"white_list":null}),
    )
    .await;
    f.expect(
        "ugos_user_password_expiry",
        json!({}),
        json!({"enable":true,"max_days":90,"warn_age":0,"force_change":false,"white_list":[]}),
    )
    .await;
    f.finish().await;
}

#[tokio::test]
async fn storage_and_file_services() {
    let mut f = Fixture::start().await;
    let pool = json!({"name":"md1","label":"Mirror","level":"raid1","status":1,
        "total":100,"used":40,"free":60,"total_disk_num":2,"progress":0,"remaining_time":0,
        "disks":[],"spare":null,"trim":null,"data_scrub":null,"support_delete":true,
        "support_extend":false,"support_hot_spare":false,"support_ssd_cache":false});
    f.get("v1/storage/pool/list", json!({"result":[pool]}))
        .await;
    f.expect("ugos_pool_list", json!({}), json!([pool])).await;
    f.get("v1/storage/pool/list", json!({"result":[pool]}))
        .await;
    f.expect("ugos_pool_show", json!({"name":"mirror"}), pool)
        .await;
    let volume = json!({"name":"vol1","label":"Media","poolname":"md1","device":"dm0",
        "filesystem":"btrfs","mntpath":"/media","mntpaths":["/media"],"total":100,
        "used":40,"available":60,"status":1,"health":1,"is_home":false,"ready_to_use":true,
        "space_alert_percent":80,"describe":""});
    f.get("v1/storage/volume/list", json!({"result":[volume]}))
        .await;
    f.expect("ugos_volume_list", json!({}), json!([volume]))
        .await;
    f.get("v1/storage/volume/list", json!({"result":[volume]}))
        .await;
    f.expect("ugos_volume_show", json!({"name":"/media/"}), volume)
        .await;
    f.get("v1/storage/volume/list", json!({"result":[]})).await;
    assert_eq!(
        f.rpc.text("ugos_volume_show", json!({"name":"gone"})).await,
        "error: volume not found: gone"
    );
    f.get(
        "v1/filemgr/getShareList",
        json!({"result":[{"id":2,"name":"photos","path":"/media/photos"}]}),
    )
    .await;
    f.expect("ugos_share_list",json!({}),json!([{"id":2,"name":"photos","path":"/media/photos","filesystem":"","owner":"","time_backup":false,"ctime":0,"mtime":0}])).await;
    f.get(
        "v1/group/list",
        json!({"list":[{"gid":5,"groupname":"staff","users":null}]}),
    )
    .await;
    f.expect(
        "ugos_group_list",
        json!({}),
        json!([{"gid":5,"groupname":"staff","description":"","users":[],"utime":0}]),
    )
    .await;
    for (service, config, running) in [
        ("nfs", json!({"enableNfsServer":false}), false),
        ("ftp", json!({"enable_ftp":false,"enable_ftps":true}), true),
    ] {
        f.get(&format!("v1/file/{service}/config"), config.clone())
            .await;
        f.expect(
            "ugos_fileservice_status",
            json!({"service":service}),
            json!({"config":config,"running":running}),
        )
        .await;
    }
    f.finish().await;
}

#[tokio::test]
async fn system_and_task_progress() {
    let mut f = Fixture::start().await;
    f.get("v1/sysinfo/machine/common", json!({"model":"Lab"}))
        .await;
    f.get(
        "v1/sysinfo/machine/repair/status",
        json!({"repairStartTime":11,"repairEndTime":22}),
    )
    .await;
    f.expect(
        "ugos_system_about",
        json!({}),
        json!({"machine":{"model":"Lab"},"warranty_start_ms":11,"warranty_end_ms":22}),
    )
    .await;
    f.get(
        "v1/sysinfo/collect/getInfo",
        json!({"result":[{"name":"web","ports":"9443","type":1}]}),
    )
    .await;
    f.expect(
        "ugos_system_ports",
        json!({}),
        json!([{"name":"web","ports":"9443","udpPorts":"","description":"","type":1}]),
    )
    .await;
    f.get(
        "v1/firmware/status",
        json!({"current_version":"1.0","current_stat":2}),
    )
    .await;
    f.get("v1/firmware/version/is_new", json!({"has_version":true}))
        .await;
    f.expect("ugos_update_status",json!({}),json!({"newer_exists":true,"status":{
        "current_version":"1.0","current_stat":2,"current_stage":"","process":0,"running":false,
        "error_code":0,"error_msg":"","request_failed_reason":0,"beta":false,"prev_check_timestamp":0,"remote_base":null}})).await;
    f.get(
        "v1/firmware/manual/status",
        json!({"current_stage":"install","process":61}),
    )
    .await;
    f.expect(
        "ugos_update_progress",
        json!({}),
        json!({"current_stage":"install","process":61,"error_code":0}),
    )
    .await;
    f.get(
        "v1/backup_restore/progress?type=1",
        json!({"status":"proccessing","total":8,"completed":3}),
    )
    .await;
    f.expect(
        "ugos_backup_progress",
        json!({"restore":true}),
        json!({"status":"proccessing","total":8,"completed":3}),
    )
    .await;
    f.respond(
        "v1/backup_restore/progress?type=0",
        json!({"code":1109,"msg":"no task","data":null}),
    )
    .await;
    f.expect("ugos_backup_progress", json!({}), Value::Null)
        .await;
    f.get(
        "api/ugreen.thumb/getThumbStatus",
        json!({"status":1,"progress":25,"done":10,"total":40}),
    )
    .await;
    f.expect("ugos_index_status",json!({}),json!({"status":1,"progress":25,"done":10,"total":40,"count_down_time":0,"error_string":""})).await;
    f.get(
        "api/ugreen.thumb/getPregenList?app_id=com.ugreen.ctlmgr",
        json!({"image_quality":2,"list":null}),
    )
    .await;
    f.expect(
        "ugos_index_ranges",
        json!({}),
        json!({"image_quality":2,"video_quality":0,"list":[]}),
    )
    .await;
    f.finish().await;
}

#[tokio::test]
async fn logs_versions_and_networks() {
    let mut f = Fixture::start().await;
    f.get("v1/log/filemgr/config", json!({"status":true})).await;
    f.expect("ugos_logcenter_filemgr", json!({}), json!(true))
        .await;
    f.get(
        "v1/log/archive/visualizer/files",
        json!({"result":[{"archive_id":3,"file_name":"old.ulog"}]}),
    )
    .await;
    f.expect(
        "ugos_logcenter_archive_files",
        json!({}),
        json!([{"archive_id":3,"file_name":"old.ulog","start_time":0,"end_time":0,"in_use":false}]),
    )
    .await;
    f.get(
        "v1/versionExplorer/dataCompatibilityProgress",
        json!({"result":82}),
    )
    .await;
    f.expect("ugos_version_status", json!({}), json!(82)).await;
    f.get("v1/filemgr/getRecycleConf", json!({"desktop_recycle":true}))
        .await;
    f.expect(
        "ugos_recycle_status",
        json!({}),
        json!({"desktop_recycle":true,"dir_recycle":false}),
    )
    .await;
    f.get("v1/network/flow/get", json!({"list":null,"ver":7}))
        .await;
    f.expect("ugos_net_flow_list", json!({}), json!({"list":[]}))
        .await;
    f.get(
        "v1/iscsi/target/predict",
        json!({"name":"lab","iqn":"iqn.test"}),
    )
    .await;
    f.expect(
        "ugos_san_target_predict",
        json!({}),
        json!(["lab", "iqn.test"]),
    )
    .await;
    f.get(
        "v1/iscsi/target/conn?target_name=lab+one",
        json!({"results":[{"label":"lab one","ip":"127.0.0.1"}]}),
    )
    .await;
    f.expect(
        "ugos_san_target_connections",
        json!({"name":"lab one"}),
        json!([{"label":"lab one","ip":"127.0.0.1","iqn":"","status":""}]),
    )
    .await;
    f.finish().await;
}

#[tokio::test]
async fn kvm_inventory_and_missing_app() {
    let mut f = Fixture::start().await;
    let spec = super::network_spec();
    f.get(
        "v1/kvm/network/GetNetworkByName?name=lab",
        json!({"result":spec}),
    )
    .await;
    f.expect("ugos_network_show", json!({"name":"lab"}), spec)
        .await;
    let storage = json!({"name":"vol1","label":"Media","health":1,"status":1,
        "totalCapacity":100,"availableCapacity":60,"uuid":"vol-1","path":"/media",
        "filesystem":"btrfs","virCount":2});
    let network = json!({"networkName":"test","networkUUID":"net-1","networkLabel":"lab","networkValid":true,
        "networkType":"bridge","networkMode":"","interfaceName":"eth0","virtualDisplayNames":[],"systemNetwork":false});
    let image = json!({"id":7,"fileName":"test.iso","imageName":"test","fileSize":1234,
        "progress":100,"state":"completed","imageType":"iso","path":"/media/test.iso"});
    for (name, path, item) in [
        (
            "ugos_network_list",
            "v1/kvm/network/ShowNetworkList",
            network,
        ),
        (
            "ugos_storage_list",
            "v1/kvm/storage/ShowLocalStorageList",
            storage,
        ),
        ("ugos_image_list", "v1/kvm/image/ShowImageList", image),
        (
            "ugos_log_operators",
            "v1/kvm/logs/GetAllOperator",
            json!("bob"),
        ),
    ] {
        f.get(path, json!({"result":[item]})).await;
        f.expect(name, json!({}), json!([item])).await;
        f.respond(path, json!({"code":9404,"msg":"KVM","data":null}))
            .await;
        assert_eq!(
            f.rpc.text(name, json!({})).await,
            "error: app not found: KVM",
            "{name}"
        );
    }
    f.finish().await;
}
