use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::{Credentials, RequestKey, Session, UgosClient, UgosError, md5_hex, sha256_hex};
use crate::TlsPolicy;
use crate::test_support::{Mock, Route, Script, SecondKey, rsa_pem};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn restored() -> super::Result<UgosClient> {
    UgosClient::from_session(
        "[::1]",
        9443,
        Credentials {
            username: "fixture".into(),
            password: "fixture-only".into(),
            otp: None,
            otp_secret: None,
        },
        Session {
            token: "old+&=".into(),
            public_key: rsa_pem().into(),
        },
        &TlsPolicy::Insecure,
    )
}

#[tokio::test]
async fn repinning_preserves_ipv6_endpoint_and_session_without_changing_original_policy()
-> TestResult {
    let client = restored()?;
    let pin = crate::CertFingerprint::of(b"synthetic");
    let pinned = client.repin(pin)?;
    assert_eq!(
        client.session_addresses().await,
        [std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)]
    );
    let (host, port, policy, token) = pinned.socket_target().await?;
    assert_eq!(host, "::1");
    assert_eq!(port, 9443);
    assert_eq!(token, "old+&=");
    assert!(matches!(policy,TlsPolicy::Pinned(actual) if actual==pin));
    assert!(matches!(client.https_target().2, TlsPolicy::Insecure));
    Ok(())
}

fn cached(base: &str) -> TestResult<UgosClient> {
    let mut client = restored()?;
    client.base_url = base.into();
    client.http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()?;
    Ok(client)
}

fn server(expire_once: bool, routes: &[(&str, i32)]) -> Mock {
    Mock::spawn_with(
        Script {
            requires_otp: false,
            first_public_key: rsa_pem().into(),
            second_public_key: SecondKey::Omit,
            token_id: String::new(),
            expire_once,
            advance_clock_to: None,
        },
        routes
            .iter()
            .map(|&(suffix, code)| Route {
                suffix: suffix.into(),
                code,
                data: Value::Null,
            })
            .collect(),
    )
}

#[tokio::test]
async fn paths_queries_and_bodies_reach_the_wire() -> TestResult {
    let mock = server(false, &[]);
    let client = cached(mock.base_url())?;
    let params = &[("name", "a&b")];
    let body = json!({"ids":[7,8]});
    assert_eq!(
        client
            .get_with_params::<Value>("probe?flag=1", params)
            .await?,
        json!({"ok":true})
    );
    let _: Value = client.post("v1/add", &body).await?;
    let _: Value = client.put("v2/edit", &body).await?;
    let _: Value = client.delete_with_body("api/remove", &body).await?;
    let _: Value = client.delete_params("drop", params).await?;
    let hits = mock.all();
    assert_eq!(hits.len(), 5);
    for (hit, line) in hits.iter().zip([
        "GET /ugreen/v1/probe?flag=1&token=old%2B%26%3D&name=a%26b HTTP/1.1",
        "POST /ugreen/v1/add?token=old%2B%26%3D HTTP/1.1",
        "PUT /ugreen/v2/edit?token=old%2B%26%3D HTTP/1.1",
        "DELETE /ugreen/api/remove?token=old%2B%26%3D HTTP/1.1",
        "DELETE /ugreen/v1/drop?token=old%2B%26%3D&name=a%26b HTTP/1.1",
    ]) {
        assert_eq!(hit.headers.lines().next(), Some(line));
    }
    for hit in &hits[1..4] {
        assert_eq!(hit.body, body);
    }
    Ok(())
}

#[tokio::test]
async fn expiry_refreshes_shared_session_and_replays_original_body_once() -> TestResult {
    let mock = server(true, &[]);
    let client = cached(mock.base_url())?;
    let sibling = client.clone();
    let _ = sibling.public_key().await?;
    let body = json!({"id":9});
    assert_eq!(
        client.put::<Value, _>("edit", &body).await?,
        json!({"ok":true})
    );
    let hits = mock.ending_with("/edit");
    assert_eq!(hits.len(), 2);
    for (hit, token) in hits.iter().zip(["old%2B%26%3D", "token-0"]) {
        assert_eq!(hit.method, "PUT");
        assert_eq!(hit.body, body);
        assert!(
            hit.headers
                .starts_with(&format!("PUT /ugreen/v1/edit?token={token} "))
        );
    }
    assert_eq!(mock.ending_with("/verify/login").len(), 1);
    assert_eq!(sibling.session().await.token, "token-0");
    assert!(sibling.public_key.read().await.is_none());
    Ok(())
}

#[tokio::test]
async fn second_expiry_is_terminal_even_for_downloads() -> TestResult {
    let mock = server(false, &[("/download", 1024)]);
    let client = cached(mock.base_url())?;
    assert!(matches!(
        client.get_bytes("download", &[("id", "7")]).await,
        Err(UgosError::LoginExpired)
    ));
    let hits = mock.ending_with("/download");
    assert_eq!(hits.len(), 2);
    assert!(hits[1].headers.contains("?token=token-0&id=7 "));
    assert_eq!(mock.ending_with("/verify/login").len(), 1);
    Ok(())
}

#[tokio::test]
async fn failed_refresh_preserves_cached_state_and_does_not_replay() -> TestResult {
    let mock = server(true, &[("/verify/login", 1003)]);
    let client = cached(mock.base_url())?;
    let _ = client.public_key().await?;
    assert!(matches!(
        client.post::<Value, _>("edit", &json!({})).await,
        Err(UgosError::AuthFailed)
    ));
    assert_eq!(mock.ending_with("/edit").len(), 1);
    assert_eq!(mock.ending_with("/verify/login").len(), 1);
    assert_eq!(client.session().await.token, "old+&=");
    assert!(client.public_key.read().await.is_some());
    Ok(())
}

#[tokio::test]
async fn non_expiry_errors_do_not_trigger_login() -> TestResult {
    let mock = server(
        false,
        &[("/unknown", 7123), ("/invalid", 2052), ("/failed", 2063)],
    );
    let client = cached(mock.base_url())?;
    assert!(
        matches!(client.get_bytes("unknown",&[]).await,Err(UgosError::Api {code:7123,msg}) if msg=="scripted")
    );
    assert!(
        matches!(client.get::<Value>("invalid").await,Err(UgosError::ParameterError(msg)) if msg=="scripted")
    );
    assert!(matches!(
        client
            .delete_with_body::<Value, _>("failed", &json!({}))
            .await,
        Err(UgosError::OperationFailed(_))
    ));
    assert!(matches!(
        client.get::<u32>("wrong-type").await,
        Err(UgosError::Json(_))
    ));
    assert_eq!(mock.all().len(), 4);
    Ok(())
}

#[tokio::test]
async fn confirmed_methods_fetch_fresh_confirmation_before_each_call() -> TestResult {
    let mock = server(false, &[]);
    let client = cached(mock.base_url())?;
    let body = json!({"id":4});
    let _: Value = client.get_confirmed("read").await?;
    let _: Value = client.post_confirmed("add", &body).await?;
    let _: Value = client.delete_with_body_confirmed("remove", &body).await?;
    let _: Value = client.delete_encrypted_confirmed("v2/remove", &[]).await?;
    let hits = mock.all();
    assert_eq!(hits.len(), 8);
    for (pair, method) in hits
        .as_chunks::<2>()
        .0
        .iter()
        .zip(["GET", "POST", "DELETE", "DELETE"])
    {
        assert!(pair[0].path.ends_with("/verify/check"));
        assert_eq!(pair[1].method, method);
        assert!(
            pair[1]
                .headers
                .to_ascii_lowercase()
                .contains("x-curpass-token: ")
        );
        assert!(!pair[1].headers.contains("fixture-only"));
    }
    assert_eq!(hits[3].body, body);
    assert_eq!(hits[5].body, body);
    Ok(())
}

#[tokio::test]
async fn missing_confirmation_key_stops_before_mutation() -> TestResult {
    let mock = server(false, &[("/verify/check", 200)]);
    let client = cached(mock.base_url())?;
    assert!(matches!(
        client.post_confirmed::<Value, _>("edit", &json!({})).await,
        Err(UgosError::Encryption(_))
    ));
    assert_eq!(mock.all().len(), 1);
    assert!(mock.ending_with("/edit").is_empty());
    Ok(())
}

#[tokio::test]
async fn encrypted_calls_seal_parameters_and_accept_plain_envelopes() -> TestResult {
    let mock = server(false, &[("/remove", 1024)]);
    let client = cached(mock.base_url())?;
    let params = &[("name", "private-name")];
    let body = json!({"name":"private-name"});
    assert_eq!(
        client.get_encrypted::<Value>("v2/read", params).await?,
        json!({"ok":true})
    );
    let _: Value = client.post_encrypted("v2/add", &body).await?;
    assert!(matches!(
        client.delete_encrypted::<Value>("v2/remove", params).await,
        Err(UgosError::LoginExpired)
    ));
    let hits = mock.all();
    assert_eq!(hits.len(), 3);
    for (hit, method) in hits.iter().zip(["GET", "POST", "DELETE"]) {
        assert_eq!(hit.method, method);
        let headers = hit.headers.to_ascii_lowercase();
        assert!(headers.contains("?encrypt_query="));
        assert!(!headers.contains("token="));
        assert!(!headers.contains("private-name"));
        assert!(!headers.contains("x-curpass-token"));
        assert!(headers.contains("x-ugreen-security-code: "));
        assert!(headers.contains("x-ugreen-token: "));
        assert!(headers.contains(&format!("x-ugreen-security-key: {}", md5_hex("old+&="))));
    }
    assert!(hits[1].body["encrypt_req_body"].is_string());
    assert!(!hits[1].body.to_string().contains("private-name"));
    assert_eq!(
        hits[1].body["req_body_sha256"],
        sha256_hex(&body.to_string())
    );
    Ok(())
}

#[test]
fn sealed_response_takes_precedence_over_plain_data() -> TestResult {
    let key = RequestKey::generate(&crate::auth::parse_public_key(rsa_pem())?)?;
    let mut raw = json!({"code":200,"msg":"ok","data":0,"encrypt_resp_body":key.encrypt(r#"{"code":200,"msg":"ok","data":7}"#)?});
    assert_eq!(UgosClient::decode_encrypted::<u32>(raw.clone(), &key)?, 7);
    raw["encrypt_resp_body"] = json!(key.encrypt("not json")?);
    assert!(matches!(
        UgosClient::decode_encrypted::<u32>(raw.clone(), &key),
        Err(UgosError::Json(_))
    ));
    raw["encrypt_resp_body"] = json!("invalid!");
    assert!(matches!(
        UgosClient::decode_encrypted::<u32>(raw, &key),
        Err(UgosError::Encryption(_))
    ));
    Ok(())
}

#[tokio::test]
async fn legacy_session_lazily_fetches_missing_key_once_across_clones() -> TestResult {
    let mock = server(false, &[]);
    let client = cached(mock.base_url())?;
    client.session.write().await.public_key.clear();
    let sibling = client.clone();
    let _: Value = client.get_encrypted("v2/read", &[]).await?;
    let _: Value = sibling.get_encrypted("v2/read", &[]).await?;
    assert_eq!(mock.ending_with("/verify/login").len(), 1);
    assert_eq!(mock.ending_with("/read").len(), 2);
    assert_eq!(sibling.session().await.token, "token-0");
    assert_eq!(sibling.session().await.public_key, rsa_pem());
    Ok(())
}

#[tokio::test]
async fn invalid_cached_key_fails_before_any_request() -> TestResult {
    let mock = server(false, &[]);
    let client = cached(mock.base_url())?;
    client.session.write().await.public_key = "not a key".into();
    assert!(matches!(
        client.get_encrypted::<Value>("v2/read", &[]).await,
        Err(UgosError::Encryption(_))
    ));
    assert!(mock.all().is_empty());
    Ok(())
}

#[tokio::test]
async fn uploads_are_not_replayed_on_expiry() -> TestResult {
    let mock = server(false, &[("/upload", 1024)]);
    let client = cached(mock.base_url())?;
    let form = reqwest::multipart::Form::new().text("name", "sample");
    assert!(matches!(
        client.post_multipart::<Value>("upload", form).await,
        Err(UgosError::LoginExpired)
    ));
    assert!(matches!(
        client
            .post_bytes::<Value>("v2/upload", vec![0, 255], "sample.bin", &json!({"id":5}))
            .await,
        Err(UgosError::LoginExpired)
    ));
    let hits = mock.all();
    assert_eq!(hits.len(), 2);
    assert!(
        hits[0]
            .headers
            .starts_with("POST /ugreen/v1/upload?token=old%2B%26%3D ")
    );
    assert!(hits[0].headers.contains("multipart/form-data; boundary="));
    assert!(
        hits[1]
            .headers
            .starts_with("POST /ugreen/v2/upload HTTP/1.1")
    );
    let headers = hits[1].headers.to_ascii_lowercase();
    assert!(headers.contains("content-disposition: attachment; filename=\"sample.bin\""));
    assert!(headers.contains("content-type: application/octet-stream"));
    assert!(headers.contains("ug-param: {\"id\":5}"));
    assert!(headers.contains("x-ugreen-token: "));
    Ok(())
}

// The shared login fixture always emits a complete HTTP 200 JSON envelope.
// Serve a single GET here to vary status, media type and framing independently.
async fn download(
    status: &str,
    media: &str,
    body: &[u8],
    length: usize,
) -> TestResult<super::Result<reqwest::Response>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let client = cached(&format!("http://{}/ugreen", listener.local_addr()?))?;
    let serve = async {
        let (stream, _) = listener.accept().await?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await?, 0);
            if line == "\r\n" {
                break;
            }
        }
        let mut stream = reader.into_inner();
        let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {media}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(headers.as_bytes()).await?;
        stream.write_all(body).await
    };
    let (sent, response) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(serve, client.get_bytes("file", &[]))
    })
    .await?;
    sent?;
    Ok(response)
}

#[tokio::test]
async fn downloads_preserve_binary_and_json_file_contents() -> TestResult {
    let binary = b"\0\xff\x80";
    let response = download(
        "206 Partial Content",
        "application/octet-stream",
        binary,
        binary.len(),
    )
    .await??;
    assert_eq!(response.status(), 206);
    assert_eq!(response.bytes().await?.as_ref(), binary);
    for body in [
        br#"{"file":true}"#.as_slice(),
        br#"{"code":200,"msg":"ok","data":7}"#,
        b"not json",
    ] {
        let response = download(
            "200 OK",
            "application/json; charset=utf-8",
            body,
            body.len(),
        )
        .await??;
        assert_eq!(response.bytes().await?.as_ref(), body);
    }
    Ok(())
}

#[tokio::test]
async fn download_status_and_incomplete_json_are_transport_errors() -> TestResult {
    let body = br#"{"code":1024,"msg":"expired","data":null}"#;
    let result = download("503 Unavailable", "application/json", body, body.len()).await?;
    assert!(
        matches!(result,Err(UgosError::Http{url,source}) if source.status()==Some(reqwest::StatusCode::SERVICE_UNAVAILABLE) && source.url().is_none() && !url.contains("old"))
    );
    let result = download("200 OK", "application/json", b"{}", 3).await?;
    assert!(matches!(result,Err(UgosError::Http{source,..}) if source.status().is_none()));
    Ok(())
}
