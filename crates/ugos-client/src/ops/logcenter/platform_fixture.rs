#![allow(clippy::unwrap_used)]
use super::*;
use crate::test_support::{Mock, Script, SecondKey, rsa_pem};

pub(in crate::ops) async fn fixture(
    routes: impl IntoIterator<Item = (&'static str, i32, Value)>,
) -> (Mock, UgosClient) {
    let mock = Mock::spawn_with(
        Script {
            requires_otp: false,
            first_public_key: rsa_pem().into(),
            second_public_key: SecondKey::Omit,
            token_id: String::new(),
            expire_once: false,
            advance_clock_to: None,
        },
        routes
            .into_iter()
            .map(|(suffix, code, data)| crate::test_support::Route {
                suffix: suffix.into(),
                code,
                data,
            })
            .collect(),
    );
    let client = UgosClient::connect_for_test(
        mock.base_url(),
        crate::auth::Credentials {
            username: "synthetic".into(),
            password: "fixture".into(),
            otp: None,
            otp_secret: None,
        },
    )
    .await
    .unwrap();
    (mock, client)
}
