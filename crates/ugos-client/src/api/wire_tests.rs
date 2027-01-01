//! Exercise the real client against scripted loopback replies only.
#![allow(clippy::unwrap_used)]

use crate::test_support::{Hit, Mock, Route, Script, SecondKey, lock, rsa_pem};
use crate::{Credentials, UgosClient, error::UgosError};
use serde_json::{Value, json};

mod docker;
mod files;
mod net;
mod storage;

fn reply(path: &str, data: Value) -> Route {
    Route {
        suffix: format!("/{path}"),
        code: 200,
        data,
    }
}

fn rejected(path: &str) -> Route {
    Route {
        code: 4999,
        ..reply(path, json!({}))
    }
}

async fn connect(routes: Vec<Route>) -> (Mock, UgosClient) {
    let mock = Mock::spawn_with(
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
        mock.base_url(),
        Credentials {
            username: "fixture".into(),
            password: "example".into(),
            otp: None,
            otp_secret: None,
        },
    )
    .await
    .unwrap();
    (mock, client)
}

fn one(mock: &Mock, method: &str, path: &str) -> Hit {
    let hits = mock.ending_with(&format!("/{path}"));
    assert_eq!(hits.len(), 1, "{path}");
    let hit = hits.into_iter().next().unwrap();
    assert_eq!(hit.method, method, "{path}");
    hit
}

fn post(mock: &Mock, path: &str, expected: &Value) {
    assert_eq!(one(mock, "POST", path).body, *expected, "{path}");
}

// Hit.path drops the query. Parse the original request target, retaining repeated keys.
fn params(hit: &Hit) -> Vec<(String, String)> {
    let target = hit.headers.split_whitespace().nth(1).unwrap();
    reqwest::Url::parse(&format!("http://127.0.0.1{target}"))
        .unwrap()
        .query_pairs()
        .into_owned()
        .filter(|(name, _)| name != "token")
        .collect()
}

fn get(mock: &Mock, path: &str, expected: &[(&str, &str)]) {
    let pairs: Vec<_> = expected
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    assert_eq!(params(&one(mock, "GET", path)), pairs, "{path}");
}
