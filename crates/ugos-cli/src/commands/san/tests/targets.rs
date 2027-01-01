use super::{Fixture, Result, Step, json, key, luns, setting};

const IQN: &str = "iqn.2026-01.lab:t";
fn targets(status: i64) -> Step {
    (
        "GET iscsi/target",
        json!({"results":[{"name":"t","id":7,"iqn":IQN,"status":status,
        "chap_type":"custom","chap_info":{"type":1,"userid":"alpha"},"enable_head_crc":true,
        "luns":[{"lun_name":"disk"}]}]}),
    )
}
fn connections() -> Step {
    (
        "GET iscsi/target/conn",
        json!({"results":[{"label":"t","ip":"192.0.2.3","iqn":"iqn.lab:a","status":"active"}]}),
    )
}
fn predict() -> Step {
    ("GET iscsi/target/predict", json!({"name":"next","iqn":IQN}))
}

#[test]
fn inventory() -> Result<()> {
    Fixture::isolated(|f| {
        assert_eq!(
            f.json("target list", &[targets(2)]),
            json!([{"id":7,"name":"t","iqn":IQN,"state":"off","chap":"custom","luns":"disk"}])
        );
        f.table(
            "target show 7",
            &[targets(1)],
            &[
                "Header digest",
                "Data digest",
                "CHAP user",
                "alpha",
                "disk",
                IQN,
            ],
        );
        f.fails("target show missing", &[targets(0)], "there is no target");
        assert_eq!(
            f.invoke("target predict", &[predict()], "table", None).0,
            format!("next\n{IQN}\n")
        );
        for (args, filter) in [("target connections", ""), ("target connections t", "t")] {
            let (out, r) = f.json_with_requests(args, &[connections()]);
            assert_eq!(r[0].query, json!({"target_name":filter}));
            assert_eq!(
                out,
                json!([{"target":"t","ip":"192.0.2.3","iqn":"iqn.lab:a","status":"active"}])
            );
        }
    })
}

#[test]
fn create() -> Result<()> {
    Fixture::isolated(|f| {
        let free = ("GET iscsi/target/exist", json!({}));
        let post = ("POST iscsi/target", json!({}));
        let args = "target create t --lun disk";
        f.fails(
            args,
            &[predict(), (free.0, json!({"name_exist":true}))],
            "exists already",
        );
        let (out, r) = f.json_with_requests(
            args,
            &[
                predict(),
                free.clone(),
                free.clone(),
                luns(),
                post.clone(),
                targets(1),
            ],
        );
        assert_eq!(out["id"], 7);
        assert_eq!(r[1].query, json!({"target_name":"t"}));
        assert_eq!(r[2].query, json!({"target_iqn":IQN}));
        assert_eq!(
            r[4].body,
            json!({"name":"t","iqn":IQN,"lun_id":12,"chap_type":"close","chap_info":{"type":0}})
        );
        let args = format!("target create t --lun 12 --iqn {IQN} --chap default");
        f.fails(
            &args,
            &[free.clone(), free.clone(), luns(), setting(0)],
            "default CHAP is off",
        );
        let (_, r) = f.json_with_requests(
            &args,
            &[
                free.clone(),
                free.clone(),
                luns(),
                setting(1),
                post.clone(),
                targets(1),
            ],
        );
        assert_eq!(r[4].body["chap_type"], "default");
        let (_, r) = f.json_with_requests(
            "target create t --lun disk --chap one-way --chap-user alpha --chap-password-stdin",
            &[
                predict(),
                free.clone(),
                free,
                luns(),
                key(),
                post,
                targets(1),
            ],
        );
        let body = &r[5].body;
        assert_eq!(body["chap_type"], "custom");
        assert_eq!(body["chap_info"]["type"], 1);
        assert_eq!(body["chap_info"]["userid"], "alpha");
        assert_eq!(body["chap_info"]["password"].as_str().unwrap().len(), 344);
    })
}

#[test]
fn edits() -> Result<()> {
    Fixture::isolated(|f| {
        let put = ("PUT iscsi/target", json!({}));
        f.fails(
            "target edit t --chap off",
            &[targets(1), connections()],
            "pass --force",
        );
        f.fails(
            "target edit t --multi-conn on",
            &[targets(4)],
            "target is busy",
        );
        for (flag, head, data) in [
            ("--head-crc off", false, false),
            ("--data-crc on", true, true),
        ] {
            let (_, r) = f.json_with_requests(
                &format!("target edit 7 {flag} --apply-now --multi-conn on --force"),
                &[targets(1), targets(1), put.clone(), targets(1)],
            );
            assert_eq!(r[2].query, json!({"id":"7"}));
            assert_eq!(
                r[2].body,
                json!({"name":"t","iqn":IQN,"multi_conn":true,"chap_type":"custom",
                "chap_info":{"type":1,"apply_now":true},"crc_info":{"enable_head_crc":head,"enable_data_crc":data,"apply_now":true}})
            );
        }
        let (out, r) = f.json_with_requests(
            "target edit t --new-name new --iqn iqn.lab:new --chap off --force",
            &[
                targets(1),
                put,
                (targets(1).0, json!({"results":[{"name":"new","id":7}]})),
            ],
        );
        assert_eq!(out["name"], "new");
        assert_eq!(r[1].body["iqn"], "iqn.lab:new");
        assert_eq!(r[1].body["chap_type"], "close");
        assert_eq!(r[1].body["chap_info"], json!({"type":0,"apply_now":false}));
    })
}

#[test]
fn lifecycle() -> Result<()> {
    Fixture::isolated(|f| {
        for (args, route, before, after) in [
            ("target enable 7", "POST iscsi/target/enable", 2, 1),
            (
                "target disable t --force",
                "POST iscsi/target/disable",
                1,
                2,
            ),
        ] {
            let (out, r) =
                f.json_with_requests(args, &[targets(before), (route, json!({})), targets(after)]);
            assert_eq!(r[1].query, json!({"id":"7"}));
            assert_eq!(r[1].body, json!({}));
            assert_eq!(out["status"], after);
        }
        for args in ["target disable t", "target delete t"] {
            f.fails(args, &[targets(1), connections()], "pass --force");
        }
        f.fails("target delete t --with-lun", &[targets(1)], "pass --force");
        for (args, check, route, confirmed) in [
            (
                "target delete t",
                (connections().0, json!({"results":[]})),
                "DELETE iscsi/target",
                false,
            ),
            (
                "target delete t --with-lun --force",
                key(),
                "POST iscsi/target/deleteWithLun",
                true,
            ),
        ] {
            let (out, r) = f.invoke(
                args,
                &[
                    targets(1),
                    check,
                    (route, json!({})),
                    (targets(1).0, json!({"results":[]})),
                ],
                "table",
                None,
            );
            assert_eq!(out, "The target t is deleted\n");
            assert_eq!(r[2].body, json!({"target_ids":[7],"exclude":false}));
            assert_eq!(r[2].confirmation.len(), if confirmed { 344 } else { 0 });
        }
    })
}

#[test]
fn failed_writes_do_not_report_success() -> Result<()> {
    Fixture::isolated(|f| {
        f.fails(
            "target delete t --force",
            &[targets(1), ("DELETE iscsi/target", json!(null))],
            "4321",
        );
        f.fails(
            "target enable t",
            &[
                targets(2),
                ("POST iscsi/target/enable", json!({})),
                ("GET iscsi/target", json!({"results":[]})),
            ],
            "there is no target",
        );
    })
}
