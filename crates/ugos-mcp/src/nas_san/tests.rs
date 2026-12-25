//! Scripted loopback HTTPS only. Match the complete request sequence, including
//! readbacks and the absence of writes after a refusal.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::nas;
use serde_json::{Value, json};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    time::timeout,
};
use ugos_client::{Credentials, Session, TlsPolicy};

// Like the catalog fixture, use only Python's stdlib and an ephemeral certificate.
const SERVER: &str = r"
import socketserver, base64, http.server, json, select, ssl, subprocess, sys, tempfile, urllib.parse
steps = json.loads(sys.argv[1])
failed = False

class Handler(http.server.BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def do_GET(self):
        global failed
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qsl(url.query, keep_blank_values=True)
        if url.path == '/ugreen/v2/storage/disk/list':
            if [k for k, v in query] != ['encrypt_query'] or not query[0][1]:
                failed = True
            path = 'v2/storage/disk/list'
        else:
            path = url.path.removeprefix('/ugreen/v1/')
            if path != 'verify/check':
                if ('token', 'fixture') in query:
                    query.remove(('token', 'fixture'))
                else:
                    failed = True
            if query:
                path += '?' + urllib.parse.urlencode(query)
        raw = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        actual = [self.command, path, json.loads(raw) if raw else None]
        expected = steps.pop(0) if steps else []
        if actual != expected[:3]:
            print('unexpected', actual, 'expected', expected[:3], file=sys.stderr)
            failed = True
            self.send_error(400)
            return
        if path == 'iscsi/target/deleteWithLun' or (path == 'iscsi/lun' and self.command == 'DELETE'):
            if not self.headers.get('X-CurPass-Token'):
                failed = True
        data = json.dumps(dict(code=200, msg='ok', data=expected[3])).encode()
        self.send_response(200)
        if path == 'verify/check':
            self.send_header('X-Rsa-Token', base64.b64encode(pem.encode()).decode())
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    do_POST = do_PUT = do_DELETE = do_GET
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
with tempfile.TemporaryDirectory() as folder:
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-keyout', 'key', '-out', 'cert'], cwd=folder, check=True, stderr=subprocess.PIPE)
    ctx.load_cert_chain(folder + '/cert', folder + '/key')
    pem = subprocess.check_output(['openssl', 'x509', '-in', 'cert', '-pubkey', '-noout'], cwd=folder).decode()
with socketserver.TCPServer(('127.0.0.1', 0), Handler) as server:
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(json.dumps([server.server_address[1], pem]), flush=True)
    while True:
        ready, _, _ = select.select([server, sys.stdin], [], [], 15)
        if not ready:
            sys.exit('fixture timed out')
        if server not in ready:
            break
        server.handle_request()
    sys.exit(bool(steps) or failed)
";

async fn exercise(steps: Vec<Value>, run: impl AsyncFnOnce(&UgosClient)) {
    timeout(Duration::from_secs(20), async {
        let mut child = Command::new("python3")
            .args(["-I", "-B", "-c", SERVER])
            .arg(json!(steps).to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let line = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .next_line()
            .await
            .unwrap()
            .unwrap();
        let (port, public_key) = serde_json::from_str(&line).unwrap();
        let c = UgosClient::from_session(
            "127.0.0.1",
            port,
            Credentials {
                username: "fixture".into(),
                password: String::new(),
                otp: None,
                otp_secret: None,
            },
            Session {
                token: "fixture".into(),
                public_key,
            },
            &TlsPolicy::Insecure,
        )
        .unwrap();
        run(&c).await;
        assert!(
            child.wait().await.unwrap().success(),
            "request script mismatch"
        );
    })
    .await
    .unwrap();
}

fn get(path: &str, data: Value) -> Value {
    Value::Array(vec![json!("GET"), json!(path), Value::Null, data])
}

fn params<T: serde::de::DeserializeOwned>(args: Value) -> T {
    serde_json::from_value(args).unwrap()
}

fn value(text: String) -> Value {
    serde_json::from_str(&text).map_err(|e| (e, text)).unwrap()
}

fn force(text: &str, reason: &str) {
    assert!(
        text.starts_with("refused: ")
            && text.contains(reason)
            && text.ends_with("Ask the user; repeat the call with force set only if they agree."),
        "{text}"
    );
}

fn page(rows: Value) -> Value {
    let mut page = json!({});
    page["results"] = rows;
    page
}

fn targets(rows: Value) -> Value {
    get(
        "iscsi/target?page=1&page_size=999999&name=&sort_by=&order=",
        page(rows),
    )
}

fn luns(rows: Value) -> Value {
    get("iscsi/lun?page=1&page_size=999999", page(rows))
}

fn groups(rows: Value) -> Value {
    get("iscsi/group?page=1&page_size=999999", page(rows))
}

#[tokio::test]
async fn partial_crc_preserves_other_digest_and_applies_now() {
    let before = targets(
        json!([{"id":7,"name":"old","iqn":"iqn.2025-03.com.lab:test","enable_data_crc":true,"chap_type":"close"}]),
    );
    let steps = vec![
        before.clone(),
        before,
        json!(["PUT","iscsi/target?id=7",{"name":"new","iqn":"iqn.2025-03.com.lab:test",
            "multi_conn":true,"chap_type":"close","chap_info":{"type":0,"apply_now":true},
            "crc_info":{"enable_head_crc":true,"enable_data_crc":true,"apply_now":true}},{}]),
        targets(json!([{"id":7,"name":"new","enable_head_crc":true,"enable_data_crc":true}])),
    ];
    exercise(steps, async |c| {
        let result = value(
            target_edit(
                c,
                &params(json!({"name":"old","new_name":"new","head_crc":true,
                    "apply_now":true,"force":true,"multi_conn":true})),
            )
            .await,
        );
        assert_eq!(result["name"], "new");
        assert_eq!(result["enable_data_crc"], true);
    })
    .await;
}

#[tokio::test]
async fn invalid_chap_and_sizes_stop_before_requests() {
    exercise(vec![], async |c| {
        for (chap, reason) in [
            (
                json!({"mode":"default"}),
                "the CHAP mode is off, one_way or mutual here",
            ),
            (json!({"mode":"one_way","user":""}), "user is needed"),
            (json!({"mode":"one_way","user":"a"}), "password is needed"),
            (
                json!({"mode":"mutual","user":"a","password":"x"}),
                "mutual_user is needed",
            ),
            (
                json!({"mode":"mutual","user":"a","password":"x",
                    "mutual_user":"b","mutual_password":""}),
                "mutual_password is needed",
            ),
        ] {
            assert_eq!(
                setting_set(c, &params(json!({"chap":chap,"force":true}))).await,
                format!("error: {reason}")
            );
        }
        let bad = json!({"name":"archive","volume":"Media","size":"1.5T","force":true});
        let reason = "error: a size is a whole number of GB or TB, like 100G or 2T";
        assert_eq!(lun_create(c, &params(bad.clone())).await, reason);
        assert_eq!(lun_edit(c, &params(bad)).await, reason);
        let missing = params(json!({"name":"archive","lun":"data","chap":{"mode":"one_way"}}));
        assert_eq!(target_create(c, &missing).await, "error: user is needed");
    })
    .await;
}

#[tokio::test]
async fn setting_checks_restart_consent_and_readback() {
    let old = get(
        "iscsi/setting",
        json!({"port":3260,"iqn_prefix":"iqn.old","type":1}),
    );
    let check = get(
        "iscsi/setting/portCheck?port=3261",
        json!({"is_available":true}),
    );
    let post = json!(["POST","iscsi/setting",{"port":3261,"iqn_prefix":"iqn.lab","chap_info":{"type":0}},{}]);
    let updated = get(
        "iscsi/setting",
        json!({"port":3261,"iqn_prefix":"iqn.lab","type":0}),
    );
    let steps = vec![
        old.clone(),
        old.clone(),
        check.clone(),
        old.clone(),
        check.clone(),
        post.clone(),
        old.clone(),
        old,
        check,
        post,
        updated,
    ];
    exercise(steps, async |c| {
        assert_eq!(value(setting_show(c).await)["type"], 1);
        let mut change: SanSettingParam =
            params(json!({"port":3261,"iqn_prefix":"IQN.Lab","chap":{"mode":"off"}}));
        force(&setting_set(c, &change).await, "restarts the iSCSI service");
        change.force = true;
        assert_eq!(
            setting_set(c, &change).await,
            "error: UGOS said yes but the setting did not change"
        );
        assert_eq!(value(setting_set(c, &change).await)["port"], 3261);
    })
    .await;
}

#[tokio::test]
async fn target_creation_resolves_lun_and_default_chap() {
    let name = get(
        "iscsi/target/exist?target_name=lab",
        json!({"name_exist":false}),
    );
    let iqn = get(
        "iscsi/target/exist?target_iqn=iqn.2025-03.com.lab%3Atest",
        json!({"iqn_exist":false}),
    );
    let disk = luns(json!([{"id":3,"name":"data"}]));
    let steps = vec![
        name.clone(),
        iqn.clone(),
        disk.clone(),
        get("iscsi/setting", json!({"type":0})),
        name,
        iqn,
        disk,
        get("iscsi/setting", json!({"type":1})),
        json!(["POST","iscsi/target",{"name":"lab","iqn":"iqn.2025-03.com.lab:test","lun_id":3,
            "chap_type":"default","chap_info":{"type":0}},{}]),
        targets(json!([{"id":7,"name":"lab"}])),
    ];
    exercise(steps, async |c| {
        let args = params(json!({"name":"lab","iqn":"iqn.2025-03.com.lab:test",
            "lun":"data","chap":{"mode":"default"}}));
        assert_eq!(
            target_create(c, &args).await,
            "error: the default CHAP is off in the setting"
        );
        assert_eq!(value(target_create(c, &args).await)["id"], 7);
    })
    .await;
}

#[tokio::test]
async fn target_state_and_connected_initiator_guards() {
    let on = targets(json!([{"id":7,"name":"lab","status":1}]));
    let off = targets(json!([{"id":7,"name":"lab","status":0}]));
    let conn = get(
        "iscsi/target/conn?target_name=lab",
        json!({"results":[{"iqn":"test"}]}),
    );
    let steps = vec![
        on.clone(),
        on.clone(),
        on.clone(),
        conn,
        on.clone(),
        json!(["POST", "iscsi/target/disable?id=7", {}, {}]),
        off.clone(),
        off,
        json!(["POST", "iscsi/target/enable?id=7", {}, {}]),
        on.clone(),
        on.clone(),
        on,
        key_check(),
        json!(["POST","iscsi/target/deleteWithLun",{"target_ids":[7],"exclude":false},{}]),
        targets(json!([])),
    ];
    exercise(steps, async |c| {
        assert_eq!(value(target_list(c).await)[0]["name"], "lab");
        let by_id = params(json!({"name":"7"}));
        assert_eq!(value(target_show(c, &by_id).await)["name"], "lab");
        let mut disable: SanTargetParam = params(json!({"name":"lab"}));
        force(
            &target_disable(c, &disable).await,
            "initiators are connected",
        );
        disable.force = true;
        assert_eq!(value(target_disable(c, &disable).await)["status"], 0);
        assert_eq!(value(target_enable(c, &by_id).await)["status"], 1);
        let mut delete: SanDeleteParam = params(json!({"name":"lab","with_lun":true}));
        force(&target_delete(c, &delete).await, "also destroys its LUN");
        delete.force = true;
        assert_eq!(target_delete(c, &delete).await, "The target is deleted");
    })
    .await;
}

#[tokio::test]
async fn lun_creation_checks_volume_capacity_and_normalizes_units() {
    let empty = luns(json!([]));
    let volume = get(
        "storage/volume/list",
        json!({"result":[{"name":"vol1","label":"Media","available":2_147_483_648_i64,"ready_to_use":true}]}),
    );
    let steps = vec![
        empty.clone(),
        volume.clone(),
        empty.clone(),
        volume.clone(),
        empty,
        volume,
        json!(["POST","iscsi/lun",{"name":"data","volume_name":"vol1",
            "type":"thin","desc":"backup","size":1,"size_type":"TB"},{}]),
        luns(json!([{"name":"data","id":8}])),
    ];
    exercise(steps, async |c| {
        let mut args: LunCreateParam =
            params(json!({"name":"data","volume":"Media","size":"1tb","desc":"backup"}));
        assert_eq!(
            lun_create(c, &args).await,
            "error: a thick LUN cannot be larger than the free space"
        );
        args.thin = true;
        force(&lun_create(c, &args).await, "volume can run full");
        args.force = true;
        assert_eq!(value(lun_create(c, &args).await)["id"], 8);
    })
    .await;
}

#[tokio::test]
async fn lun_growth_resolves_implicit_rw_and_explicit_ro() {
    let old = luns(json!([{"id":8,"name":"data","type":"thin","size":2_147_483_648_i64}]));
    let acl = groups(json!([{"name":"writers","id":5},{"name":"readers","id":6}]));
    let steps = vec![
        old.clone(),
        old.clone(),
        old.clone(),
        old.clone(),
        old,
        acl.clone(),
        acl,
        json!(["PUT","iscsi/lun?id=8",{"name":"store","desc":"backup","size":3,"size_type":"GB",
            "enable_fua":true,"access_type":"custom",
            "group_access":[
                {"group_id":5,"group_name":"writers","access_mode":"rw","desc":""},
                {"group_id":6,"group_name":"readers","access_mode":"ro","desc":""}]},{}]),
        luns(json!([{"id":8,"name":"store","size":3_221_225_472_i64}])),
    ];
    exercise(steps, async |c| {
        assert_eq!(
            lun_edit(c, &params(json!({"name":"data","size":"1G","force":true}))).await,
            "error: a LUN cannot be made smaller"
        );
        force(
            &lun_edit(c, &params(json!({"name":"data","access":"all"}))).await,
            "new access rule",
        );
        for (rules, reason) in [
            (json!([]), "custom access names at least one group"),
            (json!(["a=bad"]), "a group gets rw or ro"),
        ] {
            let args = params(json!({"name":"data","access":"groups","groups":rules,"force":true}));
            assert_eq!(lun_edit(c, &args).await, format!("error: {reason}"));
        }
        let args = params(
            json!({"name":"data","new_name":"store","desc":"backup","size":"3G",
                "fua":true,"groups":["writers","readers=ro"],"force":true}),
        );
        assert_eq!(value(lun_edit(c, &args).await)["size"], 3_221_225_472_i64);
    })
    .await;
}

#[tokio::test]
async fn mapped_lun_requires_confirmation_then_checks_disappearance() {
    let page = luns(json!([{"id":8,"name":"data","targets":[{"target_name":"lab"}]}]));
    let steps = vec![
        page.clone(),
        page.clone(),
        page.clone(),
        page,
        key_check(),
        json!(["DELETE","iscsi/lun",{"lun_ids":[8],"exclude":false},{}]),
        luns(json!([])),
    ];
    exercise(steps, async |c| {
        assert_eq!(value(lun_list(c).await)[0]["name"], "data");
        assert_eq!(
            value(lun_show(c, &params(json!({"name":"8"}))).await)["targets"][0]["target_name"],
            "lab"
        );
        let mut args: SanDeleteParam = params(json!({"name":"data"}));
        force(&lun_delete(c, &args).await, "mapped to lab");
        args.force = true;
        assert_eq!(lun_delete(c, &args).await, "The LUN is deleted");
    })
    .await;
}

fn key_check() -> Value {
    json!(["POST","verify/check",{"username":"fixture"},{}])
}

#[tokio::test]
async fn group_membership_and_bound_lun_guards() {
    const A: &str = "iqn.1991-05.com.example:a";
    const B: &str = "iqn.1991-05.com.example:b";
    let check = |iqn: &str| json!(["POST","iscsi/group/check",{"iqns":[iqn]},{"result":[]}]);
    let initial = groups(json!([{"id":9,"name":"lab","initiator_iqns":[A]}]));
    let updated = groups(json!([{"id":9,"name":"next","desc":"new","initiator_iqns":[B]}]));
    let bound = get(
        "iscsi/group/bind?group_id=9",
        json!({"result":[{"name":"store"}]}),
    );
    let steps = vec![
        groups(json!([])),
        check(A),
        json!(["POST","iscsi/group",{"name":"lab","desc":"","iqns":[A]},{}]),
        initial.clone(),
        initial.clone(),
        initial.clone(),
        check(B),
        bound.clone(),
        initial,
        check(B),
        bound.clone(),
        json!(["PUT","iscsi/group?id=9",{"name":"next","desc":"new","iqns":[B]},{}]),
        updated.clone(),
        updated.clone(),
        bound.clone(),
        updated,
        bound,
        json!(["DELETE","iscsi/group",{"group_ids":[9],"exclude":false},{}]),
        groups(json!([])),
    ];
    exercise(steps, async |c| {
        let create = params(json!({"name":"lab","iqns":[A]}));
        assert_eq!(value(group_create(c, &create).await)["id"], 9);
        assert_eq!(value(group_list(c).await)[0]["initiator_iqns"], json!([A]));
        let mut edit: GroupEditParam =
            params(json!({"name":"lab","new_name":"next","desc":"new","remove":[A],"add":[B]}));
        force(&group_edit(c, &edit).await, "bound to the LUNs store");
        edit.force = true;
        assert_eq!(
            value(group_edit(c, &edit).await)["initiator_iqns"],
            json!([B])
        );
        let mut delete: SanDeleteParam = params(json!({"name":"next"}));
        force(&group_delete(c, &delete).await, "bound to the LUNs store");
        delete.force = true;
        assert_eq!(group_delete(c, &delete).await, "The group is deleted");
    })
    .await;
}

#[tokio::test]
async fn disk_handlers_resolve_slot_to_device_for_followups() {
    // The v2 request uses the ephemeral public key. Return a plain UGOS envelope.
    let disks = get(
        "v2/storage/disk/list",
        json!({"result":[{"name":"sda","dev_name":"/dev/sda","slot":"bay1"}]}),
    );
    let steps = vec![
        disks.clone(),
        disks.clone(),
        get(
            "storage/disk/attribute?disk=%2Fdev%2Fsda",
            json!({"model":"test"}),
        ),
        disks.clone(),
        get(
            "storage/disk/smart/info?disk=%2Fdev%2Fsda",
            json!({"progress":43}),
        ),
        disks.clone(),
        get(
            "storage/disk/detection/list?disk=%2Fdev%2Fsda",
            json!({"result":[{"time":42}]}),
        ),
        get("storage/disk/cron/list", json!({"result":[]})),
        disks,
    ];
    exercise(steps, async |c| {
        assert_eq!(value(nas::disk_list(c).await)[0]["slot"], "bay1");
        let shown = value(nas::disk_show(c, "BAY1").await);
        assert_eq!(shown["disk"]["name"], "sda");
        assert_eq!(shown["attribute"]["model"], "test");
        assert_eq!(value(nas::disk_smart(c, "bay1").await)["progress"], 43);
        assert_eq!(value(nas::disk_history(c, "bay1").await)[0]["time"], 42);
        assert_eq!(value(nas::disk_plans(c).await), json!([]));
        assert_eq!(
            nas::disk_show(c, "absent").await,
            "error: disk not found: absent"
        );
    })
    .await;
}

#[test]
fn target_protection_distinguishes_off_and_both_custom_modes() {
    let off = params(json!({"mode":"off"}));
    assert!(matches!(protection(&off), Ok(Protection::None)));
    let mut chap: ChapParam = params(json!({
        "mode":"one_way", "user":"first", "password":"a",
        "mutual_user":"second", "mutual_password":"b"
    }));
    assert!(
        matches!(protection(&chap), Ok(Protection::Custom(Chap::OneWay {user,password}))
        if user == "first" && password == "a")
    );
    chap.mode = "mutual".into();
    assert!(
        matches!(protection(&chap), Ok(Protection::Custom(Chap::Mutual {
        user,password,mutual_user,mutual_password
    })) if user == "first" && password == "a" && mutual_user == "second" && mutual_password == "b")
    );
}
