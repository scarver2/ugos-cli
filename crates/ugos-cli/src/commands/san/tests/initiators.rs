use super::{Fixture, Result, Step, groups, json};

fn empty() -> Step {
    ("GET iscsi/group", json!({"results":null}))
}
fn bound() -> Step {
    ("GET iscsi/group/bind", json!({"result":[{"name":"disk"}]}))
}
fn check() -> Step {
    ("POST iscsi/group/check", json!({"result":[]}))
}

#[test]
fn creation() -> Result<()> {
    Fixture::isolated(|f| {
        f.table(
            "group list",
            &[groups()],
            &["Initiators", "iqn.lab:a, iqn.lab:b", "other"],
        );
        let args = "group create lab --iqn iqn.lab:a --iqn iqn.lab:b --desc test";
        f.fails(args, &[groups()], "exists already");
        f.fails(
            "group create lab --iqn A --iqn a",
            &[empty()],
            "in the list twice",
        );
        f.fails(
            args,
            &[
                empty(),
                (
                    check().0,
                    json!({"result":[{"iqn":"iqn.lab:a","is_exist":true,"group_name":"other"}]}),
                ),
            ],
            "belongs to the group",
        );
        let (out, r) = f.json_with_requests(
            args,
            &[empty(), check(), ("POST iscsi/group", json!({})), groups()],
        );
        assert_eq!(r[1].body, json!({"iqns":["iqn.lab:a","iqn.lab:b"]}));
        assert_eq!(
            r[2].body,
            json!({"name":"lab","desc":"test","iqns":["iqn.lab:a","iqn.lab:b"]})
        );
        assert_eq!(
            out,
            json!([{"id":4,"name":"lab","desc":"test","initiators":"iqn.lab:a, iqn.lab:b"}])
        );
    })
}

#[test]
fn membership() -> Result<()> {
    Fixture::isolated(|f| {
        let args = "group edit 4 --new-name new --desc changed --remove IQN.LAB:A --add iqn.lab:c";
        let put = ("PUT iscsi/group", json!({}));
        f.fails(args, &[groups(), check(), bound()], "pass --force");
        f.fails(
            "group edit lab --desc changed",
            &[groups(), put.clone(), groups()],
            "group did not change",
        );
        let after = (
            groups().0,
            json!({"results":[{"id":4,"name":"new","desc":"changed","initiator_iqns":["iqn.lab:b","iqn.lab:c"]}]}),
        );
        let (out, r) = f.json_with_requests(
            &format!("{args} --force"),
            &[groups(), check(), bound(), put, after],
        );
        assert_eq!(r[1].body, json!({"iqns":["iqn.lab:b","iqn.lab:c"]}));
        assert_eq!(r[2].query, json!({"group_id":"4"}));
        assert_eq!(r[3].query, json!({"id":"4"}));
        assert_eq!(
            r[3].body,
            json!({"name":"new","desc":"changed","iqns":["iqn.lab:b","iqn.lab:c"]})
        );
        assert_eq!(out[0]["initiators"], "iqn.lab:b, iqn.lab:c");
    })
}

#[test]
fn deletion() -> Result<()> {
    Fixture::isolated(|f| {
        f.fails("group delete lab", &[groups(), bound()], "pass --force");
        let (out, r) = f.invoke(
            "group delete lab --force",
            &[
                groups(),
                bound(),
                ("DELETE iscsi/group", json!({})),
                empty(),
            ],
            "table",
            None,
        );
        assert_eq!(r[2].body, json!({"group_ids":[4],"exclude":false}));
        assert_eq!(out, "The group lab is deleted\n");
    })
}
