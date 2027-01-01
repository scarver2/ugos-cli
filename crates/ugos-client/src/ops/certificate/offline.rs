//! Opaque bytes stand in for PEM files. No mutation lock or trust store is touched.
use super::{Bundle, CertFingerprint, archive, identity, install, list, pem::ValidatedChain};
use crate::client::loopback::{Scratch, Step, Test, file, get, setup, upload};
use crate::error::UgosError::{Io, Json, LoginExpired, Refused};
use serde_json::{Value, json};
use std::io::{Cursor, Write};
use zip::{ZipWriter, write::SimpleFileOptions};

const LIST: &str = "v1/security/ssl/list";
const EXPORT: &str = "v1/security/ssl/export?cert=fixture";
const IMPORT: &str = "v1/security/ssl/import?cover=0";

pub(super) fn inventory(subject: &str, expires: u64, default: u8, used: Value) -> Step {
    let mut entry =
        json!({"subject":subject,"issuer":"fake","expired":expires,"isDefault":default});
    entry["beUsed"] = used;
    get(LIST, json!({"result":[entry]}))
}

pub(super) fn bundle() -> Bundle {
    Bundle {
        chain: ValidatedChain {
            subject: "fixture".into(),
            expires: 42,
            leaf_pem: b"leaf".to_vec(),
            intermediates_pem: b"chain".to_vec(),
            fingerprint: CertFingerprint::of(b"leaf"),
        },
        key: b"placeholder".to_vec(),
    }
}

#[tokio::test]
async fn inventory_accepts_null_assignments_but_rejects_malformed_entries() -> Test {
    let (c, s) = setup(vec![
        inventory("fixture", 42, 1, json!(null)),
        inventory("other", 77, 0, json!(["ftps"])),
        inventory("bad", 42, 0, json!("ftps")),
        get(LIST, json!({"result":[{}]})),
    ])
    .await?;
    let entries = list(&c).await?;
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(
        (
            entry.subject.as_str(),
            entry.issuer.as_str(),
            entry.expired,
            entry.is_default
        ),
        ("fixture", "fake", 42, 1)
    );
    assert_eq!(entry.be_used.len(), 0);
    assert_eq!(list(&c).await?[0].be_used, ["ftps"]);
    for _ in 0..2 {
        assert!(matches!(list(&c).await, Err(Json(_))));
    }
    s.finish().await
}

#[tokio::test]
async fn reserved_names_stop_before_inventory() -> Test {
    let (c, s) = setup(vec![]).await?;
    let mut new = bundle();
    for name in ["uGreen", "UGREENLINK", "Ug.Link", "UGLink"] {
        new.chain.subject = name.into();
        assert!(matches!(install(&c,&new,true).await, Err(Refused(m)) if m.contains("reserved")));
    }
    s.finish().await
}

#[tokio::test]
async fn protected_or_unconfirmed_slots_stop_before_export() -> Test {
    for (default, used, replace, reason) in [
        (1, json!([]), true, "default"),
        (0, json!(["ftps"]), true, "unassigned"),
        (0, json!(null), false, "replace-unused"),
    ] {
        let (c, s) = setup(vec![inventory("fixture", 42, default, used)]).await?;
        assert!(
            matches!(install(&c,&bundle(),replace).await, Err(Refused(m)) if m.contains(reason))
        );
        s.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn invalid_export_blocks_replacement_before_delete() -> Test {
    let (c, s) = setup(vec![
        inventory("fixture", 42, 0, json!([])),
        get(EXPORT, json!({})).bytes(b"broken".to_vec()),
    ])
    .await?;
    assert!(matches!(install(&c,&bundle(),true).await, Err(Refused(m)) if m.contains("export")));
    s.finish().await
}

fn import(chain: bool) -> Step {
    let mut parts = vec![
        file("privkey.pem", b"placeholder".to_vec()),
        file("cert.pem", b"leaf".to_vec()),
    ];
    if chain {
        parts.push(file("chain.pem", b"chain".to_vec()));
    }
    upload(IMPORT, parts)
}

#[tokio::test]
async fn new_import_requires_matching_subject_and_expiry_after_upload() -> Test {
    for (subject, expiry, chain) in [
        ("fixture", 42, true),
        ("fixture", 42, false),
        ("other", 42, true),
        ("fixture", 43, true),
    ] {
        let mut new = bundle();
        if !chain {
            new.chain.intermediates_pem.clear();
        }
        let (c, s) = setup(vec![
            get(LIST, json!({"result":[]})),
            import(chain),
            inventory(subject, expiry, 0, json!(null)),
        ])
        .await?;
        let result = install(&c, &new, false).await;
        if subject == "fixture" && expiry == 42 {
            assert_eq!(result?.subject, "fixture");
        } else {
            assert!(matches!(result, Err(Refused(m)) if m.contains("read-back")));
        }
        s.finish().await?;
    }
    Ok(())
}

#[tokio::test]
async fn failed_import_sanitizes_errors_and_preserves_expiry_without_retry() -> Test {
    for code in [777, 1024, 1005] {
        let (c, s) = setup(vec![import(true).fail(code)]).await?;
        let result = bundle().upload(&c).await;
        match code {
            1024 => assert!(matches!(result, Err(LoginExpired))),
            777 => assert!(
                matches!(result, Err(Refused(m)) if m.contains("777") && !m.contains("fixture error"))
            ),
            _ => assert!(
                matches!(result, Err(Refused(m)) if m.contains("upload failed") && !m.contains("fixture error"))
            ),
        }
        s.finish().await?;
    }
    Ok(())
}

#[test]
fn equality_requires_both_leaf_fingerprint_and_intermediates() {
    let new = bundle();
    let mut other = bundle();
    assert!(new.same(&other));
    other.chain.intermediates_pem.clear();
    assert!(!new.same(&other));
    other
        .chain
        .intermediates_pem
        .clone_from(&new.chain.intermediates_pem);
    other.chain.fingerprint = CertFingerprint::of(b"other");
    assert!(!new.same(&other));
}

#[test]
fn local_identity_distinguishes_missing_and_invalid_input() -> Test {
    let dir = Scratch::new()?;
    let path = dir.0.join("fixture.pem");
    assert!(matches!(identity(&path), Err(Io { .. })));
    std::fs::write(&path, b"sensitive placeholder")?;
    assert!(matches!(identity(&path), Err(Refused(m)) if !m.contains("sensitive")));
    Ok(())
}

fn zip(entries: &[(&str, &[u8])]) -> Test<Vec<u8>> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for &(name, data) in entries {
        writer.start_file(name, SimpleFileOptions::default())?;
        writer.write_all(data)?;
    }
    Ok(writer.finish()?.into_inner())
}

#[tokio::test]
async fn export_joins_chain_once_and_leaf_read_does_not_require_key() -> Test {
    for leaf in [b"leaf".as_slice(), b"leaf\n"] {
        let data = zip(&[
            ("cert.pem", leaf),
            ("chain.pem", b"chain"),
            ("privkey.pem", b"key"),
        ])?;
        let (c, s) = setup(vec![get(EXPORT, json!({})).bytes(data)]).await?;
        assert_eq!(
            archive::read(&c, "fixture").await?,
            (b"leaf\nchain".to_vec(), b"key".to_vec())
        );
        s.finish().await?;
    }
    let data = zip(&[("cert.pem", b"leaf")])?;
    let (c, s) = setup(vec![get(EXPORT, json!({})).bytes(data)]).await?;
    assert_eq!(archive::leaf(&c, "fixture").await?, b"leaf");
    s.finish().await
}

#[tokio::test]
async fn exports_reject_empty_missing_oversized_and_unexpected_members() -> Test {
    for step in [
        get(EXPORT, json!({})).fail(777),
        get(EXPORT, json!({})).bytes(vec![]),
        get(EXPORT, json!({})).bytes(zip(&[])?),
        get(EXPORT, json!({})).bytes(zip(&[("cert.pem", b"leaf")])?),
        get(EXPORT, json!({})).bytes(zip(&[("cert.pem", b""), ("privkey.pem", b"key")])?),
        get(EXPORT, json!({})).bytes(zip(&[("cert.pem", b"leaf"), ("privkey.pem", b"")])?),
        get(EXPORT, json!({})).bytes(zip(&[
            ("cert.pem", b"leaf"),
            ("privkey.pem", b"key"),
            ("extra", b"x"),
        ])?),
        get(EXPORT, json!({})).bytes(zip(&[
            ("cert.pem", &vec![0; 8 * 1024 * 1024 + 1]),
            ("privkey.pem", b"key"),
        ])?),
    ] {
        let (c, s) = setup(vec![step]).await?;
        assert!(
            matches!(archive::read(&c,"fixture").await, Err(Refused(m)) if m.contains("invalid or oversized"))
        );
        s.finish().await?;
    }
    Ok(())
}
