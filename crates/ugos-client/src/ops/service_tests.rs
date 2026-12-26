//! Loopback contracts for service operations. Static routes model unchanged
//! readback, including servers that acknowledge writes without applying them.
mod accounts;
mod bins;
mod folders;
mod protocols;
use crate::{
    auth::Credentials,
    client::UgosClient,
    error::{Result, UgosError},
    test_support::{Mock, Route, Script, SecondKey, rsa_pem},
};
use serde_json::{Value, json};

fn ok(path: &str, data: Value) -> Route {
    Route {
        suffix: format!("/{path}"),
        code: 200,
        data,
    }
}

fn fail(path: &str, code: i32) -> Route {
    Route {
        code,
        ..ok(path, json!({}))
    }
}

async fn setup(routes: Vec<Route>) -> Result<(Mock, UgosClient)> {
    let mock = Mock::spawn_with(
        Script {
            requires_otp: false,
            first_public_key: rsa_pem().into(),
            second_public_key: SecondKey::Omit,
            token_id: String::new(),
            expire_once: false,
            advance_clock_to: None,
        },
        routes,
    );
    let client = UgosClient::connect_for_test(
        mock.base_url(),
        Credentials {
            username: "fixture".into(),
            password: "synthetic".into(),
            otp: None,
            otp_secret: None,
        },
    )
    .await?;
    Ok((mock, client))
}

fn trace(mock: &Mock, paths: &[&str]) {
    let hits = mock.all();
    assert!(hits[0].path.ends_with("/verify/check"));
    assert!(hits[1].path.ends_with("/verify/login"));
    let api = &hits[2..];
    assert_eq!(
        api.len(),
        paths.len(),
        "{:?}",
        api.iter().map(|h| &h.path).collect::<Vec<_>>()
    );
    for (hit, path) in api.iter().zip(paths) {
        assert!(
            hit.path.ends_with(&format!("/{path}")),
            "{} expected {path}",
            hit.path
        );
    }
}

fn refused<T>(result: Result<T>, text: &str) {
    let error = result.err();
    assert!(
        matches!(&error, Some(UgosError::Refused(m)) if m.contains(text)),
        "expected {text:?}, got {error:?}"
    );
}

fn force<T>(result: Result<T>, text: &str) {
    let error = result.err();
    assert!(
        matches!(&error, Some(UgosError::NeedsForce(m)) if m.contains(text)),
        "expected {text:?}, got {error:?}"
    );
}

const DIR: &str = "getDirFileListV2";
