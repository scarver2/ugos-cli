use super::{Peer, Value, get, json, param, parsed, post};
use crate::{nas_access as access, nas_policy as policy};

fn users() -> Value {
    get("user/list", json!({"list":[{"uid":42,"username":"sam"}]}))
}

#[tokio::test]
async fn permissions_resolve_same_name_in_distinct_namespaces() {
    let peer = Peer::start(vec![
        users(),
        get(
            "user/permission/42",
            json!({"result":[{"name":"docs","permission":-1,"permission_mask":5}]}),
        ),
        get("group/list", json!({"list":[{"gid":8,"groupname":"sam"}]})),
        get("group/permission/8", json!({"result":null})),
    ])
    .await;
    let p = param(json!({"name":"sam"}));
    let rows = parsed(&access::permissions(&peer.client, &p, false).await);
    assert_eq!(rows[0]["permission"], -1);
    assert_eq!(rows[0]["permission_mask"], 5);
    assert_eq!(
        parsed(&access::permissions(&peer.client, &p, true).await),
        json!([])
    );
    peer.finish().await;
}

#[tokio::test]
async fn quota_units_and_removal_use_resolved_volume_and_readback() {
    let path = "user/quota/42";
    let read = |hard: i64| {
        get(
            path,
            json!({"ext4":[{"path":"/data/one","hard":hard}],"btrfs":null}),
        )
    };
    let mut steps = vec![users(), read(0)];
    let cases = [(" 2 gB ", 0, 2_097_152), ("NoNe", 2_097_152, 0)];
    for (_, before, after) in cases {
        steps.extend([
            users(),
            get("user/check/quota", json!({"result":true})),
            read(before),
            post(path, json!([{"path":"/data/one","hard":after}]), json!({})),
            read(after),
        ]);
    }
    let peer = Peer::start(steps).await;
    let quota = parsed(&access::quota(&peer.client, &param(json!({"name":"sam"}))).await);
    assert_eq!(quota["ext4"][0]["path"], "/data/one");
    for (limit, _, after) in cases {
        let p = param(json!({"account":"sam","volume":"one","limit":limit}));
        assert_eq!(
            parsed(&access::quota_set(&peer.client, &p).await)["ext4"][0]["hard"],
            after
        );
    }
    peer.finish().await;
}

#[tokio::test]
async fn quota_rejects_unavailable_or_oversized_limits_before_write() {
    let peer = Peer::start(vec![
        users(),
        get("user/check/quota", json!({"result":false})),
        users(),
        get("user/check/quota", json!({"result":true})),
        get(
            "user/quota/42",
            json!({"btrfs":[{"path":"one","max_value":1_048_576}]}),
        ),
    ])
    .await;
    let p = param(json!({"account":"sam","volume":"one","limit":"2M"}));
    for reason in ["offers no quotas", "more than the volume holds"] {
        assert!(access::quota_set(&peer.client, &p).await.contains(reason));
    }
    peer.finish().await;
}

#[tokio::test]
async fn rules_merge_explicit_false_and_preserve_unspecified_fields() {
    let path = "user/config/global";
    let old = get(
        path,
        json!({"min_length":12,"must_contain_num":true,"disable_common_pwd":true}),
    );
    let next = json!({
        "min_length":12,"must_contain_num":false,"disable_common_pwd":true,
        "disable_contain_key":true,"must_contain_case":true,"must_contain_special_char":true
    });
    let peer = Peer::start(vec![
        old.clone(),
        old,
        post(path, next.clone(), json!({})),
        get(path, next.clone()),
    ])
    .await;
    let c = &peer.client;
    assert!(
        policy::rules(c, &param(json!({"min_length":5})))
            .await
            .contains("6 to 127")
    );
    let p = param(json!({"digit":false,"no_username":true,"mixed_case":true,"special":true}));
    assert_eq!(parsed(&policy::rules(c, &p).await), next);
    peer.finish().await;
}

#[tokio::test]
async fn expiry_rejects_short_validity_unknown_exemption_and_lockout() {
    let old = get("user/config/password", json!({"max_days":30,"enable":true}));
    let peer = Peer::start(vec![old.clone(), old.clone(), users(), old]).await;
    for (args, reason) in [
        (json!({"warn_days":30}), "longer than the warning"),
        (json!({"exempt":["missing"]}), "no account"),
        (json!({"force_change":true}), "refused: accounts"),
    ] {
        let result = policy::expiry(&peer.client, &param(args)).await;
        assert!(result.contains(reason), "{result}");
    }
    peer.finish().await;
}

#[tokio::test]
async fn password_timestamp_and_otp_refusal_resolve_the_account() {
    let peer = Peer::start(vec![
        users(),
        get(
            "user/passwd/lastChangeTime/42",
            json!({"result":1_700_000_000}),
        ),
        users(),
    ])
    .await;
    let p = param(json!({"account":"sam"}));
    assert_eq!(
        parsed(&policy::password_changed(&peer.client, &p).await),
        1_700_000_000
    );
    assert!(
        policy::otp_disable(&peer.client, &p)
            .await
            .starts_with("refused:")
    );
    peer.finish().await;
}

#[tokio::test]
async fn invitation_queues_and_missing_application_ids() {
    let me = get("user/current/user", json!({"uid":42}));
    let peer = Peer::start(vec![
        me.clone(),
        get("user/invite/list", json!({"result":null})),
        me.clone(),
        get(
            "user/invite/agree/list",
            json!({"result":[{"ID":4,"username":"sam"}]}),
        ),
        me.clone(),
        me,
    ])
    .await;
    let c = &peer.client;
    let request = |action: &str| param(json!({"action":action}));
    assert_eq!(
        parsed(&policy::invite(c, &request("requests")).await),
        json!([])
    );
    assert_eq!(
        parsed(&policy::invite(c, &request("processed")).await)[0]["ID"],
        4
    );
    for action in ["approve", "reject"] {
        assert!(
            policy::invite(c, &request(action))
                .await
                .contains("name the application: id")
        );
    }
    peer.finish().await;
}
