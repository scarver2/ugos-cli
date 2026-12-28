#![allow(clippy::unwrap_used)]

use super::*;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

// Registry URLs always use HTTPS. Generate an ephemeral Ed25519 identity in memory
// and pin just this mock's certificate on its test client.
pub fn identity() -> (TlsAcceptor, reqwest::Client) {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    let key = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
    // Minimal DER certificate with empty issuer and subject. Only the public
    // key and signature vary, and Ed25519 fixes the lengths of both fields.
    let algorithm = b"\x30\x05\x06\x03\x2b\x65\x70";
    let mut tbs = vec![0x30, 95, 0xa0, 3, 2, 1, 2, 2, 1, 1];
    tbs.extend(algorithm);
    tbs.extend(b"\x30\x00\x30\x1e\x17\x0d240101000000Z\x17\x0d490101000000Z\x30\x00");
    tbs.extend([0x30, 42]);
    tbs.extend(algorithm);
    tbs.extend([3, 33, 0]);
    tbs.extend(pair.public_key().as_ref());
    let mut cert = vec![0x30, 0x81, 171];
    cert.extend(&tbs);
    cert.extend(algorithm);
    cert.extend([3, 65, 0]);
    cert.extend(pair.sign(&tbs).as_ref());
    let pin = crate::CertFingerprint::of(&cert);
    let http = crate::tls::http_client(&crate::tls::TlsPolicy::Pinned(pin)).unwrap();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert)],
            PrivatePkcs8KeyDer::from(key.as_ref().to_vec()).into(),
        )
        .unwrap();
    (TlsAcceptor::from(Arc::new(config)), http)
}

struct Reply(u16, String, String);
fn ok(body: &str) -> Reply {
    Reply(200, String::new(), body.into())
}
fn status(code: u16) -> Reply {
    Reply(code, String::new(), String::new())
}
fn challenge() -> Reply {
    Reply(401,"WWW-Authenticate: Bearer realm=\"https://MOCK_HOST/token\",service=fixture,scope=\"ignored\"\r\n".into(),String::new())
}

async fn registry(replies: Vec<Reply>) -> (Registry, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let image = ImageRef::parse(&format!("{addr}/team/app:demo")).unwrap();
    let mut reg = Registry::new(image, None).unwrap();
    let (acceptor, http) = identity();
    reg.http = http;
    let task = tokio::spawn(async move {
        let mut log = vec![];
        for Reply(code, headers, body) in replies {
            let (stream, _) =
                tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let mut reader = BufReader::new(acceptor.accept(stream).await.unwrap());
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut request).await.unwrap() > 0);
            }
            assert!(request.starts_with("GET "));
            log.push(request);
            let headers = headers.replace("MOCK_HOST", &addr.to_string());
            let response = format!(
                "HTTP/1.1 {code} Fixture\r\n{headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
            reader.get_mut().shutdown().await.unwrap();
        }
        log
    });
    (reg, task)
}

fn digest(body: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(body)))
}
fn descriptor(body: &str) -> Value {
    json!({"digest":digest(body),"size":body.len()})
}
fn platform() -> Platform {
    Platform::parse("linux/arm64").unwrap()
}

#[test]
fn reference_normalization_distinguishes_tags_and_pins() {
    for (input, repo, tagged) in [
        (" docker.io/tool:RC1 ", "library/tool", "tool:RC1"),
        ("library/app", "library/app", "app:latest"),
        ("docker.io/team/app", "team/app", "team/app:latest"),
        ("localhost/app:1", "app", "localhost/app:1"),
    ] {
        let image = ImageRef::parse(input).unwrap();
        assert_eq!(image.repository, repo);
        assert_eq!(image.tagged().unwrap(), tagged);
    }
    let image = ImageRef::parse(&format!("app:ignored@sha256:{}", "AB".repeat(32))).unwrap();
    assert_eq!(
        image.reference.as_str(),
        format!("sha256:{}", "ab".repeat(32))
    );
    assert!(image.tagged().is_none());
    for bad in [
        "/app",
        "team/",
        ":tag",
        "app\tx",
        &format!("app@sha256:{}", "g".repeat(64)),
    ] {
        assert!(matches!(
            ImageRef::parse(bad),
            Err(UgosError::ParameterError(_))
        ));
    }
}

#[test]
fn explicit_variants_require_exact_matches() {
    let requested = Platform::parse("linux/arm/v7").unwrap();
    assert_eq!(requested.to_string(), "linux/arm/v7");
    let mut offered = ManifestPlatform {
        architecture: "arm".into(),
        os: "linux".into(),
        variant: Some("v7".into()),
    };
    assert!(requested.matches(&offered));
    assert!(!Platform::parse("linux/arm").unwrap().matches(&offered));
    offered.variant = None;
    assert!(!requested.matches(&offered));
    offered.os = "other".into();
    assert!(!Platform::parse("linux/arm").unwrap().matches(&offered));
    for bad in [
        "linux/",
        "/arm",
        "linux/arm/",
        "linux/x86_64",
        "linux/arm/v-7",
    ] {
        assert!(Platform::parse(bad).is_err());
    }
}

#[test]
fn tar_and_digest_boundaries() {
    let header = tar_header(&"x".repeat(99), TAR_MAX_SIZE).unwrap();
    assert_eq!(&header[124..136], b"77777777777\0");
    assert_eq!(&header[257..265], b"ustar\x0000");
    assert!(tar_header("é", 0).is_err());
    assert_eq!(tar_padding(511), [0]);
    assert_eq!(tar_padding(0), Vec::<u8>::new());
    for bad in [
        "sha256:abc",
        &format!("sha256:{}", "z".repeat(64)),
        &format!("other:{}", "a".repeat(64)),
    ] {
        assert!(matches!(hex_of(bad), Err(UgosError::OperationFailed(_))));
    }
}

#[test]
fn challenges_keep_quoted_commas_and_trim_unquoted_fields() {
    assert_eq!(
        parse_challenge(" realm=\"a,b\",service= host , scope=pull, junk"),
        [
            ("realm".into(), "a,b".into()),
            ("service".into(), "host".into()),
            ("scope".into(), "pull".into())
        ]
    );
    assert_eq!(
        parse_challenge("realm=\"unfinished"),
        [("realm".into(), "unfinished".into())]
    );
}

#[tokio::test]
async fn bearer_retry_limits_scope_preserves_accept_and_reuses_token() {
    for (body, expected) in [
        (r#"{"token":"primary","access_token":"other"}"#, "primary"),
        (r#"{"access_token":"alternate"}"#, "alternate"),
    ] {
        let (mut reg, task) = registry(vec![challenge(), ok(body), ok("{}"), ok("{}")]).await;
        let login = RegistryLogin {
            user: "sample".into(),
            password: "placeholder".into(),
        };
        let debug = format!("{login:?}");
        assert!(debug.contains("<redacted>") && !debug.contains("placeholder"));
        reg.login = Some(login);
        let (manifest, _) = reg.manifest("demo").await.unwrap();
        assert_eq!(manifest.media_type.as_deref(), Some("application/json"));
        let _ = reg.manifest("again").await.unwrap();
        let log = task.await.unwrap();
        assert!(
            log[1].starts_with(
                "GET /token?service=fixture&scope=repository%3Ateam%2Fapp%3Apull HTTP"
            )
        );
        for request in &log[..2] {
            assert!(request.contains("authorization: Basic "));
        }
        for request in &log[2..] {
            assert!(request.contains(&format!("authorization: Bearer {expected}\r\n")));
        }
        for i in [0, 2, 3] {
            assert!(log[i].contains(&format!("accept: {MANIFEST_ACCEPT}\r\n")));
        }
    }
}

#[tokio::test]
async fn authentication_rejects_missing_realm_token_and_repeated_challenges() {
    let (mut reg, _) = registry(vec![]).await;
    assert!(matches!(
        reg.authenticate("Basic").await,
        Err(UgosError::Refused(_))
    ));
    assert!(
        matches!(reg.authenticate("Bearer service=test").await,Err(UgosError::OperationFailed(s)) if s.contains("without realm"))
    );
    for (replies, reason) in [
        (vec![challenge(), status(403)], "refused a token"),
        (vec![challenge(), ok("{}")], "without a token"),
        (
            vec![challenge(), ok(r#"{"token":"fixture"}"#), challenge()],
            "refused access",
        ),
    ] {
        let (mut reg, task) = registry(replies).await;
        let err = reg.resolve(&platform()).await.unwrap_err();
        assert!(err.to_string().contains(reason), "{err}");
        let _ = task.await.unwrap();
    }
}

#[tokio::test]
async fn registry_statuses_distinguish_absence_denial_and_service_errors() {
    let (mut reg, task) = registry(vec![status(404), status(403), status(503)]).await;
    let name = format!("{}/team/app:demo", reg.image().registry);
    assert!(
        matches!(reg.resolve(&platform()).await,Err(UgosError::NotFound{kind:"image",name:n}) if n==name)
    );
    assert!(
        matches!(reg.resolve(&platform()).await,Err(UgosError::Refused(s)) if s.contains("403"))
    );
    assert!(
        matches!(reg.resolve(&platform()).await,Err(UgosError::OperationFailed(s)) if s.contains("503"))
    );
    let _ = task.await.unwrap();
}

#[tokio::test]
async fn index_reports_only_known_platforms_and_variants() {
    let index = json!({"manifests":[descriptor("none"),{"digest":"x","size":1,"platform":{"os":"unknown"}},
        {"digest":"y","size":1,"platform":{"os":"linux","architecture":"amd64"}},
        {"digest":"z","size":1,"platform":{"os":"linux","architecture":"arm","variant":"v7"}}]});
    let (mut reg, task) = registry(vec![ok(&index.to_string())]).await;
    assert!(
        matches!(reg.resolve(&platform()).await,Err(UgosError::NotFound{kind:"platform",name}) if name=="linux/arm64 (the image offers linux/amd64, linux/arm/v7)")
    );
    let _ = task.await.unwrap();
}

#[tokio::test]
async fn invalid_manifests_and_digest_mismatches_fail_before_blob_requests() {
    let config = descriptor("{}");
    let (mut reg, task) = registry(vec![
        ok("bad"),
        ok("{}"),
        ok(&json!({"config":config}).to_string()),
        ok("bad"),
    ])
    .await;
    assert!(matches!(
        reg.resolve(&platform()).await,
        Err(UgosError::Json(_))
    ));
    assert!(
        matches!(reg.resolve(&platform()).await,Err(UgosError::OperationFailed(s)) if s.contains("no configuration"))
    );
    assert!(
        matches!(reg.resolve(&platform()).await,Err(UgosError::OperationFailed(s)) if s.contains("no layers"))
    );
    reg.image.reference = Reference::Digest(digest("expected"));
    assert!(
        matches!(reg.resolve(&platform()).await,Err(UgosError::OperationFailed(s)) if s.contains(&digest("bad")))
    );
    let _ = task.await.unwrap();
}

fn take_entry<'a>(archive: &mut &'a [u8], name: &str) -> &'a [u8] {
    let (header, rest) = archive.split_at(512);
    assert_eq!(&header[..=name.len()], format!("{name}\0").as_bytes());
    let size = usize::from_str_radix(std::str::from_utf8(&header[124..135]).unwrap(), 8).unwrap();
    let (block, remaining) = rest.split_at(size.next_multiple_of(512));
    assert!(block[size..].iter().all(|b| *b == 0));
    *archive = remaining;
    &block[..size]
}

#[tokio::test]
async fn selected_manifest_drives_archive_names_contents_order_and_progress() {
    let config = "{}";
    let layer = "a".repeat(512);
    let tail = "end";
    let manifest =
        json!({"config":descriptor(config),"layers":[descriptor(&layer),descriptor(tail)]})
            .to_string();
    let mut selected = descriptor(&manifest);
    selected["platform"] = json!({"os":"linux","architecture":"arm64","variant":"v8"});
    let index = json!({"manifests":[descriptor("attestation"),selected]}).to_string();
    for pinned in [false, true] {
        let (mut reg, task) = registry(vec![
            ok(&index),
            ok(&manifest),
            ok(config),
            ok(&layer),
            ok(tail),
        ])
        .await;
        let tags = if pinned {
            reg.image.reference = Reference::Digest(digest(&index));
            vec![]
        } else {
            vec![format!("{}/team/app:demo", reg.image().registry)]
        };
        let resolved = reg.resolve(&platform()).await.unwrap();
        assert_eq!(resolved.manifest_digest, digest(&manifest));
        assert_eq!(resolved.total_size(), 517);
        let dir = std::env::temp_dir().join(format!("ugos-archive-{}", getrandom::u64().unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let dest = dir.join("image.tar");
        let progress = Mutex::new(vec![]);
        let result = reg
            .write_archive(&resolved, &dest, &|done, total| {
                progress.lock().unwrap().push((done, total));
            })
            .await;
        let bytes = std::fs::read(&dest);
        std::fs::remove_dir_all(dir).unwrap();
        result.unwrap();
        let log = task.await.unwrap();
        for (i, (line, id)) in log
            .iter()
            .zip([
                reg.image().reference.as_str(),
                &digest(&manifest),
                &digest(config),
                &digest(&layer),
                &digest(tail),
            ])
            .enumerate()
        {
            let kind = if i < 2 { "manifests" } else { "blobs" };
            assert!(line.starts_with(&format!("GET /v2/team/app/{kind}/{id} HTTP")));
        }
        let progress = progress.into_inner().unwrap();
        assert!(progress.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(progress.iter().all(|(_, total)| *total == 517));
        assert_eq!(progress.last(), Some(&(517, 517)));
        let bytes = bytes.unwrap();
        let mut rest = bytes.as_slice();
        let config_name = format!("{}.json", &digest(config)[7..]);
        let names = [
            format!("{}.tar", &digest(&layer)[7..]),
            format!("{}.tar", &digest(tail)[7..]),
        ];
        assert_eq!(take_entry(&mut rest, &config_name), config.as_bytes());
        assert_eq!(take_entry(&mut rest, &names[0]), layer.as_bytes());
        assert_eq!(take_entry(&mut rest, &names[1]), tail.as_bytes());
        let metadata: Value =
            serde_json::from_slice(take_entry(&mut rest, "manifest.json")).unwrap();
        assert_eq!(
            metadata,
            json!([{"Config":config_name,"Layers":names,"RepoTags":tags}])
        );
        assert_eq!(rest, [0; 1024]);
    }
}

#[tokio::test]
async fn blobs_check_size_before_digest_and_never_pad_bad_data() {
    let blob: Descriptor = serde_json::from_value(descriptor("abc")).unwrap();
    for (body, reason) in [
        ("abcd", "larger than"),
        ("ab", "ended after 2 of 3"),
        ("xyz", "arrived with digest"),
    ] {
        let (mut reg, task) = registry(vec![ok(body)]).await;
        let mut out = vec![];
        let mut done = 0;
        let result = reg
            .copy_blob(&blob, "layer.tar", &mut out, &mut done, 3, &|_, _| {})
            .await;
        assert!(matches!(result,Err(UgosError::OperationFailed(s)) if s.contains(reason)));
        assert!(done <= 3);
        assert_eq!(out.len() as u64, 512 + done);
        let _ = task.await.unwrap();
    }
}

#[tokio::test]
async fn archive_creation_and_header_io_failures_are_contextual() {
    let (mut reg, _) = registry(vec![]).await;
    let config = serde_json::from_value(descriptor("abc")).unwrap();
    let resolved = Resolved {
        manifest_digest: digest("manifest"),
        config,
        layers: vec![],
    };
    assert!(matches!(
        reg.write_archive(&resolved, &std::env::temp_dir(), &|_, _| {})
            .await,
        Err(UgosError::Io { .. })
    ));
    let mut short = &mut [0u8; 10][..];
    let mut done = 0;
    assert!(matches!(
        reg.copy_blob(
            &resolved.config,
            "config.json",
            &mut short,
            &mut done,
            3,
            &|_, _| {}
        )
        .await,
        Err(UgosError::Io { .. })
    ));
    assert_eq!(done, 0);
}
