#![allow(clippy::unwrap_used)]
use super::mock::{delete, get, post, setup, upload};
use super::*;

const RULES: &str = "user/config/global";
const EXPIRY: &str = "user/config/password";
const PENDING: &str = "user/invite/list";

#[tokio::test]
async fn rules_merge_explicit_false_and_preserve_unspecified_flags() {
    for n in [6, 127] {
        let expected = json!({"min_length":n,"disable_contain_key":false,"disable_common_pwd":true,
        "must_contain_case":true,"must_contain_num":false,"must_contain_special_char":true});
        let current = json!({
            "disable_contain_key":true,"must_contain_num":true,"must_contain_case":true
        });
        let (c, m) = setup(vec![
            get(RULES, current),
            post(RULES, expected.clone()),
            get(RULES, expected),
        ])
        .await;
        let change = RulesChange {
            min_length: Some(n),
            no_username: Some(false),
            no_common: Some(true),
            digit: Some(false),
            special: Some(true),
            mixed_case: None,
        };
        assert_eq!(set_password_rules(&c, &change).await.unwrap().min_length, n);
        m.finish().await;
    }
}

#[tokio::test]
async fn rules_reject_invalid_lengths_and_stale_flags() {
    let (c, m) = setup(vec![
        get(RULES, json!({})),
        get(RULES, json!({})),
        get(RULES, json!({})),
        post(
            RULES,
            json!(PasswordRules {
                must_contain_case: true,
                ..Default::default()
            }),
        ),
        get(RULES, json!({})),
    ])
    .await;
    for n in [5, 128] {
        let change = RulesChange {
            min_length: Some(n),
            ..Default::default()
        };
        let result = set_password_rules(&c, &change).await;
        assert!(matches!(result,Err(UgosError::Refused(s)) if s.contains("6 to 127")));
    }
    let change = RulesChange {
        mixed_case: Some(true),
        ..Default::default()
    };
    let result = set_password_rules(&c, &change).await;
    assert!(matches!(result,Err(UgosError::Refused(s)) if s.contains("did not change")));
    m.finish().await;
}

#[tokio::test]
async fn expiry_validates_merged_days_before_writing() {
    let cases = [
        (Some(0), None),
        (Some(1000), None),
        (None, Some(-1)),
        (None, Some(100)),
        (Some(5), None),
        (None, Some(31)),
    ];
    let (c, m) = setup(
        cases
            .iter()
            .map(|_| get(EXPIRY, json!({"max_days":30,"warn_age":5})))
            .collect(),
    )
    .await;
    for (max_days, warn_days) in cases {
        let change = ExpiryChange {
            max_days,
            warn_days,
            ..Default::default()
        };
        assert!(matches!(
            set_password_expiry(&c, &change, true).await,
            Err(UgosError::Refused(_))
        ));
    }
    m.finish().await;
}

#[tokio::test]
async fn expiry_checks_exempt_accounts_and_inherited_lockout() {
    let current = json!({"force_change":true,"max_days":1,"white_list":null});
    let expected = json!({"enable":true,"force_change":true,"max_days":999,"warn_age":99,"white_list":["sky"]});
    let (c, m) = setup(vec![
        get(EXPIRY, current.clone()),
        get("user/list", json!({"list":[]})),
        get(EXPIRY, current.clone()),
        get("user/list", json!({"list":[{"username":"sky"}]})),
        get(EXPIRY, current),
        get("user/list", json!({"list":[{"username":"sky"}]})),
        post(EXPIRY, expected.clone()),
        get(EXPIRY, expected),
    ])
    .await;
    let change = ExpiryChange {
        enable: Some(true),
        force_change: None,
        max_days: Some(999),
        warn_days: Some(99),
        exempt: Some(vec!["sky".into()]),
    };
    assert!(
        matches!(set_password_expiry(&c,&change,true).await,Err(UgosError::Refused(s)) if s.contains("sky"))
    );
    assert!(matches!(
        set_password_expiry(&c, &change, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    assert_eq!(
        set_password_expiry(&c, &change, true)
            .await
            .unwrap()
            .white_list,
        ["sky"]
    );
    m.finish().await;
}

#[tokio::test]
async fn expiry_detects_each_verified_field_reverting() {
    let expected =
        json!({"enable":false,"max_days":1,"warn_age":0,"force_change":true,"white_list":["sky"]});
    for (key, value) in [
        ("enable", json!(true)),
        ("max_days", json!(2)),
        ("force_change", json!(false)),
    ] {
        let mut after = expected.clone();
        after[key] = value;
        let (c, m) = setup(vec![
            get(EXPIRY, json!({"white_list":["sky"],"enable":true})),
            post(EXPIRY, expected.clone()),
            get(EXPIRY, after),
        ])
        .await;
        let change = ExpiryChange {
            enable: Some(false),
            max_days: Some(1),
            warn_days: Some(0),
            force_change: Some(true),
            exempt: None,
        };
        assert!(
            matches!(set_password_expiry(&c,&change,false).await,Err(UgosError::Refused(s)) if s.contains("did not change"))
        );
        m.finish().await;
    }
}

#[tokio::test]
async fn otp_requires_positive_uid_and_force_and_propagates_rejection() {
    let (c, m) = setup(vec![
        post("otp/disable", json!({"uid":9})).fail(409),
        post("otp/disable", json!({"uid":9})),
    ])
    .await;
    for uid in [-1, 0] {
        assert!(matches!(
            disable_otp(&c, uid, true).await,
            Err(UgosError::Refused(_))
        ));
    }
    assert!(matches!(
        disable_otp(&c, 9, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    assert!(matches!(
        disable_otp(&c, 9, true).await,
        Err(UgosError::Api { code: 409, .. })
    ));
    disable_otp(&c, 9, true).await.unwrap();
    m.finish().await;
}

#[tokio::test]
async fn scalar_reads_default_only_when_data_is_absent_or_mistyped() {
    let (c, m) = setup(vec![
        get("user/passwd/lastChangeTime/9", json!({"result":123_456})),
        get("user/passwd/lastChangeTime/9", json!({"result":"bad"})),
        get("user/import/state", json!({"is_running":true})),
        get("user/import/state", json!({})),
        get("user/priority_link", json!({"port":42})),
    ])
    .await;
    assert_eq!(last_password_change(&c, 9).await.unwrap(), 123_456);
    assert_eq!(last_password_change(&c, 9).await.unwrap(), 0);
    assert!(import_running(&c).await.unwrap());
    assert!(!import_running(&c).await.unwrap());
    assert_eq!(invite_link_base(&c).await.unwrap(), json!({"port":42}));
    m.finish().await;
}

#[tokio::test]
async fn invite_switch_checks_code_in_both_directions() {
    for (on, code, ok) in [
        (true, "abc", true),
        (true, "", false),
        (false, "", true),
        (false, "abc", false),
    ] {
        let (c, m) = setup(vec![
            post("user/invite/switch", json!({"uid":7,"enabled":on})),
            get("user/invite/state/7", json!({"result":code})),
        ])
        .await;
        assert!(matches!(
            set_invites(&c, 7, true, false).await,
            Err(UgosError::NeedsForce(_))
        ));
        let result = set_invites(&c, 7, on, on).await;
        if ok {
            assert_eq!(result.unwrap(), code);
        } else {
            assert!(matches!(result, Err(UgosError::Refused(_))));
        }
        m.finish().await;
    }
}

#[tokio::test]
async fn invitation_lists_distinguish_missing_null_and_malformed() {
    let (c, m) = setup(vec![
        get(PENDING, json!({})),
        get(PENDING, json!({"result":null})),
        get(PENDING, json!({"result":{}})),
        get(
            "user/invite/agree/list",
            json!({"result":[{"ID":12,"CreatedAt":33}]}),
        ),
    ])
    .await;
    for _ in 0..2 {
        assert_eq!(
            invitations(&c, false).await.unwrap(),
            Vec::<Invitation>::new()
        );
    }
    assert!(matches!(
        invitations(&c, false).await,
        Err(UgosError::Json(_))
    ));
    let rows = invitations(&c, true).await.unwrap();
    assert_eq!((rows[0].id, rows[0].created_at), (12, 33));
    m.finish().await;
}

#[tokio::test]
async fn decisions_require_pending_id_and_valid_role() {
    let pending = || get(PENDING, json!({"result":[{"ID":3}]}));
    let body = json!({"id":3,"account":{
        "role":"users","description":"sample","groups":[{"name":"blue"}],
        "email":"","enable_home_dir":true,"dir_quota":0,"unit":1
    }});
    let (c, m) = setup(vec![
        pending(),
        pending(),
        pending(),
        post("user/invite/agree", body),
        pending(),
        delete("user/invite/3", json!({})),
    ])
    .await;
    let mut how = Approval {
        role: "admin".into(),
        description: "sample".into(),
        groups: vec!["blue".into()],
        home_dir: true,
    };
    assert!(matches!(
        approve(&c, 3, &how, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    assert!(matches!(
        approve(&c, 3, &Approval::default(), true).await,
        Err(UgosError::Refused(_))
    ));
    how.role = "users".into();
    assert!(matches!(
        approve(&c, 4, &how, true).await,
        Err(UgosError::Refused(_))
    ));
    assert!(matches!(reject(&c, 4).await, Err(UgosError::Refused(_))));
    approve(&c, 3, &how, false).await.unwrap();
    reject(&c, 3).await.unwrap();
    m.finish().await;
}

#[tokio::test]
async fn builtin_avatar_requires_an_offered_name() {
    let (c, m) = setup(vec![
        get("user/headpic/list", json!({"list":[1]})),
        get("user/headpic/list", json!({"list":["owl"]})),
        upload(
            "user/change/headpic/8",
            &["name=\"icon\"\r\n\r\nowl", "name=\"file\"\r\n\r\n\r\n"],
            json!({"icon_value":"new"}),
        ),
    ])
    .await;
    let avatar = Avatar::Builtin("owl".into());
    assert!(matches!(
        set_avatar(&c, 8, &avatar).await,
        Err(UgosError::Refused(_))
    ));
    assert_eq!(set_avatar(&c, 8, &avatar).await.unwrap(), "new");
    m.finish().await;
}

struct Files(std::path::PathBuf);
impl Files {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("ugos-policy-{}", getrandom::u64().unwrap()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn uploads_reject_wrong_extensions_missing_empty_and_eight_mib_files() {
    let (c, m) = setup(vec![]).await;
    let files = Files::new();
    let bad = files.0.join("bad.txt");
    assert!(matches!(
        read_import(&c, &bad).await,
        Err(UgosError::Refused(_))
    ));
    assert!(matches!(
        set_avatar(&c, 1, &Avatar::File(bad)).await,
        Err(UgosError::Refused(_))
    ));
    let sheet = files.0.join("rows.xls");
    let pic = files.0.join("sample.jpg");
    assert!(matches!(
        read_import(&c, &sheet).await,
        Err(UgosError::Io { .. })
    ));
    assert!(matches!(
        set_avatar(&c, 1, &Avatar::File(pic.clone())).await,
        Err(UgosError::Io { .. })
    ));
    for size in [0, 8 * 1024 * 1024] {
        for path in [&sheet, &pic] {
            std::fs::File::create(path).unwrap().set_len(size).unwrap();
        }
        assert!(matches!(
            read_import(&c, &sheet).await,
            Err(UgosError::Refused(_))
        ));
        assert!(matches!(
            set_avatar(&c, 1, &Avatar::File(pic.clone())).await,
            Err(UgosError::Refused(_))
        ));
    }
    m.finish().await;
}

#[tokio::test]
async fn file_avatar_and_import_preserve_filename_bytes_and_validated_rows() {
    let files = Files::new();
    let pic = files.0.join("sample.PNG");
    let sheet = files.0.join("rows.XLSX");
    std::fs::write(&pic, "picture-data").unwrap();
    std::fs::write(&sheet, "table-data").unwrap();
    let row = ImportRow {
        username: "sky".into(),
        valid: true,
        groups: vec![json!({"name":"blue"})],
        ..Default::default()
    };
    let import = |data| {
        upload(
            "user/import",
            &["filename=\"rows.XLSX\"", "table-data"],
            data,
        )
    };
    let (c, m) = setup(vec![
        upload(
            "user/change/headpic/1",
            &["filename=\"sample.PNG\"", "picture-data", "name=\"icon\""],
            json!({}),
        ),
        import(json!({"result":null})),
        import(json!({"result":[]})),
        import(json!({"result":42})),
        import(json!({"result":[row]})),
        post(
            "user/import/commit",
            json!({"overwrite":false,"force_change_pwd":true,"list":[row]}),
        ),
    ])
    .await;
    assert_eq!(set_avatar(&c, 1, &Avatar::File(pic)).await.unwrap(), "");
    for _ in 0..2 {
        assert!(matches!(
            read_import(&c, &sheet).await,
            Err(UgosError::Refused(_))
        ));
    }
    assert!(matches!(
        read_import(&c, &sheet).await,
        Err(UgosError::Json(_))
    ));
    let rows = read_import(&c, &sheet).await.unwrap();
    assert_eq!(rows, [row]);
    assert!(matches!(
        commit_import(&c, &rows, true, false).await,
        Err(UgosError::NeedsForce(_))
    ));
    let bad = ImportRow {
        username: "bad".into(),
        err_tip: "duplicate".into(),
        ..Default::default()
    };
    assert!(
        matches!(commit_import(&c,&[rows[0].clone(),bad],false,true).await,Err(UgosError::Refused(s)) if s=="bad: duplicate")
    );
    commit_import(&c, &rows, true, true).await.unwrap();
    m.finish().await;
}
