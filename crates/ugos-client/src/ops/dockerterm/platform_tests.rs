#![allow(clippy::unwrap_used)]
use super::*;
use crate::ops::logcenter::platform_fixture::fixture;
use crate::test_support::lock;

const LIST: &str = "/docker/container/GetTerminalList";
const ADD: &str = "/docker/container/AddTerminal";
const DEL: &str = "/docker/container/DelTerminal";
const COMMANDS: &str = "/docker/container/RecommendedTerminalCommands";

#[test]
fn markers_need_complete_ascii_status_and_preserve_unicode() {
    let end = marker().unwrap();
    let token = end
        .strip_prefix("__UGOS_")
        .unwrap()
        .strip_suffix("__")
        .unwrap();
    assert_eq!(token.len(), 16);
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
    for suffix in ["", "1", "-1\n", "１\n", "2147483648\n", "$?\r"] {
        assert_eq!(split_marker(&format!("{end}{suffix}"), &end), None);
    }
    assert_eq!(
        split_marker(&format!("λ\r\n{end}007\r\n$"), &end),
        Some(("λ\r\n".into(), 7))
    );
}

#[tokio::test]
async fn list_and_suggestions_handle_null_and_wire_names() {
    let _guard = lock().await;
    let (_mock, c) = fixture([
        (LIST, 200, json!({"result":null})),
        (COMMANDS, 200, json!({"result":null})),
    ])
    .await;
    assert!(list(&c, "unit").await.unwrap().is_empty());
    assert_eq!(suggested(&c).await.unwrap(), Vec::<String>::new());
    let (mock, c) = fixture([
        (
            LIST,
            200,
            json!({"result":[{"uuid":"a","pageID":"42","uid":7,"cmd":"demo"}]}),
        ),
        (COMMANDS, 200, json!({"result":["demo"]})),
    ])
    .await;
    let all = list(&c, "unit").await.unwrap();
    assert_eq!(all[0].page_id, "42");
    assert_eq!(all[0].state, 0);
    assert_eq!(all[0].uid, 7);
    assert!(
        mock.ending_with(LIST)[0]
            .headers
            .contains("containerId=unit&processCheck=true")
    );
    assert_eq!(suggested(&c).await.unwrap(), ["demo"]);
}
#[tokio::test]
async fn blank_command_and_capacity_stop_before_create() {
    let _guard = lock().await;
    let (mock, c) = fixture([(LIST, 200, json!({"result":vec![json!({});MAX_TERMINALS]}))]).await;
    assert!(
        matches!(open(&c,"unit"," \t").await,Err(UgosError::Refused(s)) if s.contains("empty"))
    );
    assert!(mock.ending_with(LIST).is_empty());
    assert!(
        matches!(open(&c,"unit","demo").await,Err(UgosError::Refused(s)) if s.contains("10 terminals"))
    );
    assert!(mock.ending_with(ADD).is_empty());
}
#[tokio::test]
async fn open_correlates_page_with_posted_id() {
    let _guard = lock().await;
    let (mock, c) = fixture([
        (LIST, 200, json!({"result":vec![json!({});MAX_TERMINALS-1]})),
        (ADD, 200, json!({"result":"term"})),
    ])
    .await;
    let (id, page) = open(&c, "unit", "demo").await.unwrap();
    assert_eq!(id, "term");
    assert!((100_000_000..=999_999_999).contains(&page.parse::<u32>().unwrap()));
    assert_eq!(
        mock.ending_with(ADD)[0].body,
        json!({"id":"unit","exec":"demo","pageID":page})
    );
}
#[tokio::test]
async fn creation_errors_distinguish_invalid_command_from_other_api_errors() {
    let _guard = lock().await;
    for code in [200, 2100, 7777] {
        let (_mock, c) = fixture([
            (LIST, 200, json!({"result":[]})),
            (ADD, code, json!({"result":""})),
        ])
        .await;
        let error = open(&c, "unit", "demo").await.unwrap_err();
        match code {
            200 => assert!(matches!(error,UgosError::Refused(s) if s.contains("no terminal id"))),
            2100 => assert!(
                matches!(error,UgosError::Refused(s) if s.contains("demo") && s.contains("2100"))
            ),
            _ => assert!(matches!(error, UgosError::Api { code: 7777, .. })),
        }
    }
}
#[tokio::test]
async fn removal_checks_identity_activity_and_readback() {
    let _guard = lock().await;
    let (mock, c) = fixture([(
        LIST,
        200,
        json!({"result":[{"uuid":"busy","state":1},{"uuid":"idle"}]}),
    )])
    .await;
    assert!(
        matches!(remove(&c,"unit","absent",true).await,Err(UgosError::Refused(s)) if s.contains("absent"))
    );
    assert!(matches!(
        remove(&c, "unit", "busy", false).await,
        Err(UgosError::NeedsForce(_))
    ));
    assert!(mock.ending_with(DEL).is_empty());
    for (id, force) in [("idle", false), ("busy", true)] {
        assert!(
            matches!(remove(&c,"unit",id,force).await,Err(UgosError::Refused(s)) if s.contains("still there"))
        );
        assert_eq!(
            mock.ending_with(DEL).last().unwrap().body,
            json!({"containerId":"unit","uuid":id})
        );
    }
}
#[tokio::test]
async fn failed_socket_handshake_still_attempts_cleanup() {
    let _guard = lock().await;
    // The HTTP-only loopback fixture cannot accept TLS or execute input.
    let (mock, c) = fixture([
        (LIST, 200, json!({"result":[{"uuid":"term","state":1}]})),
        (ADD, 200, json!({"result":"term"})),
    ])
    .await;
    let result = run(&c, "unit", "demo", "synthetic", Duration::from_secs(1), 100).await;
    assert!(matches!(result, Err(UgosError::Socket(_))));
    assert_eq!(
        mock.ending_with(DEL)[0].body,
        json!({"containerId":"unit","uuid":"term"})
    );
}
