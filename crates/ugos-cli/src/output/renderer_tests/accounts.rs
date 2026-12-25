use super::*;
use ugos_client::types::{
    files::FileEntry,
    shares,
    syslog::{GroupRef, User},
    users::{Group, GroupMember},
};

#[test]
fn user_summary_and_detail_agree_on_membership_and_restrictions() {
    let user = User {
        username: "sam".into(),
        uid: 42,
        role: "admin".into(),
        groups: ["lab", "dev"]
            .map(|name| GroupRef {
                name: name.into(),
                ..Default::default()
            })
            .to_vec(),
        email: "sam@example.invalid".into(),
        description: "tester".into(),
        enable_home_dir: true,
        deny_change_pwd: true,
        ..Default::default()
    };
    assert_rows(
        &[UserRow::from(&user)],
        &[[
            "sam",
            "administrator",
            "lab, dev",
            "sam@example.invalid",
            "active",
            "tester",
        ]],
    );
    assert_rows(
        &user_rows(&user),
        &[
            ["User", "sam"],
            ["UID", "42"],
            ["Role", "administrator"],
            ["Groups", "lab, dev"],
            ["Email", "sam@example.invalid"],
            ["Description", "tester"],
            ["Status", "active"],
            ["Home folder", "yes"],
            ["May change password", "no"],
        ],
    );
    let group = Group {
        groupname: "dev".into(),
        gid: 23,
        users: ["sam", "alex"]
            .map(|name| GroupMember {
                name: name.into(),
                ..Default::default()
            })
            .to_vec(),
        description: "team".into(),
        ..Default::default()
    };
    assert_rows(
        &[GroupRow::from(&group)],
        &[["dev", "23", "sam, alex", "team"]],
    );
}

#[test]
fn disabled_accounts_take_precedence_over_expiration() {
    for (role, label, disabled, expired, time, date, status) in [
        ("users", "standard", true, true, 2, "later", "disabled"),
        ("", "standard", false, true, 1, "", "disabled"),
        ("guest", "guest", false, true, 2, "past", "expired"),
        ("users", "standard", false, false, 2, "", "expires"),
        (
            "users",
            "standard",
            false,
            false,
            2,
            "tomorrow",
            "expires tomorrow",
        ),
    ] {
        let user = User {
            role: role.into(),
            disabled,
            is_expired: expired,
            expire_time: time,
            expire_date: date.into(),
            ..Default::default()
        };
        assert_rows(&[UserRow::from(&user)], &[["", label, "", "", status, ""]]);
    }
}

#[test]
fn share_details_keep_unknown_quota_units_visible() {
    let mut info = shares::ShareInfo {
        id: 7,
        name: "lab".into(),
        path: "/lab".into(),
        volume: "pool".into(),
        owner: "sam".into(),
        network_places_hide: true,
        data_check: true,
        encrypt_status: 2,
        ..Default::default()
    };
    for (quota, unit, label) in [
        (0, 1, "none"),
        (2, 1, "2 GB"),
        (3, -1, "3 ?"),
        (4, 3, "4 ?"),
    ] {
        info.quota = quota;
        info.unit = unit;
        assert_rows(
            &share_info_rows(&info),
            &[
                ["ID", "7"],
                ["Name", "lab"],
                ["Path", "/lab"],
                ["Volume", "pool"],
                ["Owner", "sam"],
                ["Quota", label],
                ["Hidden in network", "yes"],
                ["Hidden from users without access", "no"],
                ["Data checksums", "yes"],
                ["Encrypted", "yes"],
            ],
        );
    }
}

#[test]
fn acl_keeps_users_under_groups_and_distinguishes_effective_masks() {
    let acl = shares::PathAcl {
        acls: vec![
            shares::AclGroup {
                name: "dev".into(),
                select_permissions: 7,
                permission_mask: 5,
                users: vec![shares::AclUser {
                    username: "sam".into(),
                    select_permissions: -1,
                    permission_mask: 6,
                    ..Default::default()
                }],
                ..Default::default()
            },
            shares::AclGroup {
                name: "other".into(),
                select_permissions: 0,
                permission_mask: 12,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    assert_rows(
        &acl_rows(&acl),
        &[
            ["group", "dev", "rw", "read"],
            ["user", "sam", "inherit", "rw"],
            ["group", "other", "none", "mask 12"],
        ],
    );
}

#[test]
fn directories_hide_sizes_and_files_switch_binary_units() {
    let mut entry = FileEntry {
        name: "notes".into(),
        ext: "txt".into(),
        file_type: 1,
        size: 4096,
        ..Default::default()
    };
    assert_rows(&[FileRow::from(&entry)], &[["notes", "dir", "", ""]]);
    entry.file_type = 0;
    entry.mtime = 951_782_400;
    for (size, label) in [
        (1023, "1023 B"),
        (1024, "1 KiB"),
        (1 << 20, "1.0 MiB"),
        (1 << 30, "1.0 GiB"),
    ] {
        entry.size = size;
        assert_rows(
            &[FileRow::from(&entry)],
            &[["notes", "txt", label, "2000-02-29 00:00"]],
        );
    }
}
