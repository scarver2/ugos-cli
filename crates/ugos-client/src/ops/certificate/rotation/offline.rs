use super::{CertificateInfo, confirmed_web, matches_existing, settings};
use crate::client::loopback::{Test, get, setup};
use crate::error::UgosError::{Json, Refused};
use crate::ops::certificate::offline::{bundle, inventory};
use serde_json::json;

const SETTINGS: &str = "v1/security/ssl/getsettings";

#[tokio::test]
async fn service_settings_normalize_arrays_keep_extra_services_and_omit_link() -> Test {
    let (c, s) = setup(vec![get(
        SETTINGS,
        json!({
            "webserver":"fixture","ftps":[],"webdav":["other"],"custom":["test"],"ug.link":["x","y"]
        }),
    )])
    .await?;
    let fields = settings(&c).await?;
    assert_eq!(fields.len(), 4);
    assert_eq!(fields["webserver"], "fixture");
    assert_eq!(fields["ftps"], "");
    assert_eq!(fields["webdav"], "other");
    assert_eq!(fields["custom"], "test");
    s.finish().await
}

#[tokio::test]
async fn service_settings_reject_incomplete_ambiguous_and_invalid_values() -> Test {
    let (c, s) = setup(vec![
        get(SETTINGS, json!({"webserver":"fixture","ftps":[]})),
        get(
            SETTINGS,
            json!({"webserver":["x","y"],"ftps":[],"webdav":[]}),
        ),
        get(SETTINGS, json!({"webserver":null,"ftps":[],"webdav":[]})),
    ])
    .await?;
    assert!(matches!(settings(&c).await, Err(Refused(m)) if m.contains("incomplete")));
    assert!(
        matches!(settings(&c).await, Err(Refused(m)) if m.contains("ambiguous") &&  m.contains("webserver"))
    );
    assert!(matches!(settings(&c).await, Err(Json(_))));
    s.finish().await
}

#[tokio::test]
async fn shared_certificate_blocks_rotation_before_export() -> Test {
    let (c, s) = setup(vec![]).await?;
    let new = bundle();
    let existing = CertificateInfo {
        subject: "fixture".into(),
        issuer: "fake".into(),
        expired: 42,
        is_default: 0,
        be_used: vec!["webserver".into(), "webdav".into()],
    };
    assert!(
        matches!(matches_existing(&c,&new,&existing,"fixture",new.chain.fingerprint).await, Err(Refused(m)) if m.contains("other services"))
    );
    s.finish().await
}

#[tokio::test]
async fn confirmation_requires_web_assignment_and_expected_expiry() -> Test {
    let (c, s) = setup(vec![
        inventory("fixture", 42, 0, json!(["ftps"])),
        inventory("fixture", 43, 0, json!(["webserver"])),
        inventory("fixture", 42, 0, json!(["webserver"])),
    ])
    .await?;
    for _ in 0..2 {
        assert!(matches!(
            confirmed_web(&c, &bundle()).await,
            Err(Refused(_))
        ));
    }
    assert_eq!(confirmed_web(&c, &bundle()).await?.subject, "fixture");
    s.finish().await
}
