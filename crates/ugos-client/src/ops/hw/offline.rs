//! Loopback contracts. Routes are static: check outbound edits independently
//! of the scripted readback, including stale replies and failed writes.
#![allow(clippy::unwrap_used)]

mod basic_tests;
mod clock_tests;
mod related;

use crate::error::{Result, UgosError};
use crate::test_support::{Mock, Route, Script, SecondKey, rsa_pem};
use crate::{Credentials, UgosClient};
use serde_json::Value;

fn ok(path: &str, data: Value) -> Route {
    Route {
        suffix: format!("/v1/{path}"),
        code: 200,
        data,
    }
}

fn failure(path: &str) -> Route {
    Route {
        code: 1005,
        ..ok(path, serde_json::json!({}))
    }
}

async fn fixture(routes: Vec<Route>) -> (Mock, UgosClient) {
    let server = Mock::spawn_with(
        Script {
            requires_otp: false,
            first_public_key: rsa_pem().to_owned(),
            second_public_key: SecondKey::Omit,
            token_id: String::new(),
            expire_once: false,
            advance_clock_to: None,
        },
        routes,
    );
    let client = UgosClient::connect_for_test(
        server.base_url(),
        Credentials {
            username: "fixture".into(),
            password: String::new(),
            otp: None,
            otp_secret: None,
        },
    )
    .await
    .unwrap();
    (server, client)
}

fn refused<T: std::fmt::Debug>(result: Result<T>, reason: &str) {
    let error = result.unwrap_err();
    assert!(
        matches!(&error,UgosError::Refused(message) if message.contains(reason)),
        "{error:?}: expected {reason}"
    );
}

fn trace(server: &Mock, expected: &[&str]) {
    let actual: Vec<_> = server
        .all()
        .into_iter()
        .filter(|hit| !hit.path.ends_with("/verify/login") && !hit.path.ends_with("/verify/check"))
        .map(|hit| {
            format!(
                "{} {}",
                hit.method,
                hit.path.strip_prefix("/ugreen/v1/").unwrap()
            )
        })
        .collect();
    assert_eq!(actual, expected);
}

fn posts(server: &Mock, path: &str) -> Vec<Value> {
    server
        .ending_with(&format!("/v1/{path}"))
        .into_iter()
        .filter(|hit| hit.method == "POST")
        .map(|hit| hit.body)
        .collect()
}

fn query(server: &Mock, path: &str, expected: &str) {
    let hits = server.ending_with(&format!("/v1/{path}"));
    assert_eq!(hits.len(), 1);
    let target = hits[0].headers.split_whitespace().nth(1).unwrap();
    assert!(
        target.split(['?', '&']).any(|pair| pair == expected),
        "missing {expected}"
    );
}
