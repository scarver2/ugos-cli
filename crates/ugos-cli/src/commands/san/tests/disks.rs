use super::{Fixture, Result, Step, groups, json, key, luns};

fn volumes() -> Step {
    (
        "GET storage/volume/list",
        json!({"result":[{"name":"volume1","label":"Lab","available":4_294_967_296_i64,"ready_to_use":true}]}),
    )
}
fn empty() -> Step {
    ("GET iscsi/lun", json!({"results":[]}))
}
fn restricted() -> Step {
    (
        "GET iscsi/lun",
        json!({"results":[{"id":12,"name":"disk","size":2_147_483_648_i64,"access_type":"custom",
        "group_access":[{"group_id":4,"group_name":"lab","access_mode":"ro","desc":"test"}],
        "targets":[{"target_name":"archive"}]}]}),
    )
}

#[test]
fn inventory() -> Result<()> {
    Fixture::isolated(|f| {
        assert_eq!(
            f.json("lun list", &[luns()]),
            json!([{"id":12,"name":"disk","kind":"thin","size":"2 GB","used":"1 GB","volume":"Lab","target":"-","state":"normal"}])
        );
        f.table(
            "lun show 12",
            &[restricted()],
            &["Force unit access", "lab (ro)", "archive", "2 GB"],
        );
        f.fails("lun show disk", &[empty()], "there is no LUN");
        f.fails("lun list", &[("GET iscsi/lun", json!(null))], "4321");
    })
}

#[test]
fn allocation() -> Result<()> {
    Fixture::isolated(|f| {
        f.fails("lun create disk --size 0 --volume Lab", &[], "above 0");
        f.fails(
            "lun create disk --size 1G --volume Lab",
            &[luns()],
            "exists already",
        );
        let large = "lun create disk --size 1t --volume Lab";
        f.fails(large, &[empty(), volumes()], "thick LUN");
        f.fails(
            &format!("{large} --thin"),
            &[empty(), volumes()],
            "pass --force",
        );
        for (args, size, unit, kind) in [
            ("--size 1t --thin --force", 1, "TB", "thin"),
            ("--size 2GB", 2, "GB", "thick"),
        ] {
            let (out, r) = f.json_with_requests(
                &format!("lun create disk --desc data --volume Lab {args}"),
                &[empty(), volumes(), ("POST iscsi/lun", json!({})), luns()],
            );
            assert_eq!(
                r[2].body,
                json!({"name":"disk","desc":"data","size":size,"size_type":unit,"volume_name":"volume1","type":kind})
            );
            assert_eq!(out["id"], 12);
        }
    })
}

#[test]
fn edit_refusals() -> Result<()> {
    Fixture::isolated(|f| {
        f.fails("lun edit disk --size 1.5G", &[], "whole number");
        for (args, error) in [
            ("--size 1G --force", "cannot be made smaller"),
            ("--size 3G", "pass --force"),
            ("--access all", "pass --force"),
            ("--access groups --force", "at least one group"),
            ("--group lab=write --force", "rw or ro"),
        ] {
            f.fails(&format!("lun edit disk {args}"), &[luns()], error);
        }
    })
}

#[test]
fn access_changes() -> Result<()> {
    Fixture::isolated(|f| {
        let put = ("PUT iscsi/lun", json!({}));
        let (out,r)=f.json_with_requests("lun edit 12 --new-name larger --desc data --size 3g --fua on --group lab=ro --group other --force",
            &[luns(),groups(),groups(),put.clone(),(luns().0,json!({"results":[{"name":"larger","enable_fua":true}]}))]);
        assert_eq!(out["enable_fua"], true);
        assert_eq!(r[3].query, json!({"id":"12"}));
        assert_eq!(
            r[3].body,
            json!({"name":"larger","desc":"data","size":3,"size_type":"GB","enable_fua":true,
            "access_type":"custom","group_access":[{"group_id":4,"group_name":"lab","access_mode":"ro","desc":"test"},
            {"group_id":5,"group_name":"other","access_mode":"rw","desc":""}]})
        );
        let (_, r) = f.json_with_requests(
            "lun edit disk --desc new",
            &[restricted(), put.clone(), restricted()],
        );
        assert_eq!(r[1].body["access_type"], "custom");
        assert_eq!(
            r[1].body["group_access"],
            restricted().1["results"][0]["group_access"]
        );
        let (_, r) = f.json_with_requests(
            "lun edit disk --access all --force",
            &[restricted(), put, luns()],
        );
        assert_eq!(r[1].body["access_type"], "default");
        assert_eq!(r[1].body["group_access"], json!([]));
    })
}

#[test]
fn deletion() -> Result<()> {
    Fixture::isolated(|f| {
        f.fails(
            "lun delete disk",
            &[restricted()],
            "mapped to archive; pass --force",
        );
        let (out, r) = f.invoke(
            "lun delete disk --force",
            &[luns(), key(), ("DELETE iscsi/lun", json!({})), empty()],
            "table",
            None,
        );
        assert_eq!(out, "The LUN disk is deleted\n");
        assert_eq!(r[2].confirmation.len(), 344);
        assert_eq!(r[2].body, json!({"lun_ids":[12],"exclude":false}));
    })
}
