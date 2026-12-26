use super::super::docker_fixture::client;
use super::*;
use anyhow::Context as _;

#[test]
fn text_never_includes_the_truncation_notice() -> Result<()> {
    for cut in [false, true] {
        let mut out = Vec::new();
        let text = "first\r\n\x1b[31mλ\0partial";
        container_log_out(&mut out, text, cut, OutputFormat::Table)?;
        assert_eq!(out, text.as_bytes());
    }
    Ok(())
}

#[test]
fn json_distinguishes_empty_logs_and_truncation() -> Result<()> {
    for cut in [false, true] {
        for text in ["", "\"hello\"\n\\λ\0"] {
            let mut out = Vec::new();
            container_log_out(&mut out, text, cut, OutputFormat::Json)?;
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&out)?,
                serde_json::json!({"log":text,"cut_by_ugos":cut})
            );
        }
    }
    Ok(())
}

#[test]
fn log_write_errors_propagate() {
    for fmt in [OutputFormat::Table, OutputFormat::Json] {
        assert!(
            container_log_out(&mut std::io::Cursor::new([0_u8; 0]), "abc", false, fmt).is_err()
        );
    }
}

#[tokio::test]
async fn wrong_actions_leave_log_output_empty() -> Result<()> {
    let c = client()?;
    let mut out = Vec::new();
    let a = DockerAction::NetworkCheck;
    assert_eq!(
        stream_logs(&c, &a, OutputFormat::Table, &mut out)
            .await
            .err()
            .context("expected command failure")?
            .to_string(),
        "not a log command"
    );
    assert_eq!(
        docker_oplog(&c, &a, OutputFormat::Json, &mut out)
            .await
            .err()
            .context("expected command failure")?
            .to_string(),
        "not an oplog command"
    );
    assert_eq!(out, b"");
    Ok(())
}

#[tokio::test]
async fn oplog_queries_users_and_exports_do_not_print_on_transport_failure() -> Result<()> {
    let c = client()?;
    for (users, export) in [(false, false), (true, false), (false, true)] {
        let action = DockerAction::Oplog {
            user: Some("fixture".into()),
            failed: true,
            contains: Some("sample".into()),
            oldest_first: true,
            limit: 10,
            page: 2,
            users,
            export,
        };
        let mut out = Vec::new();
        let err = docker_oplog(&c, &action, OutputFormat::Table, &mut out)
            .await
            .err()
            .context("expected command failure")?;
        assert!(format!("{err:#}").contains("IPv6"), "{err:#}");
        assert_eq!(out, b"");
    }
    Ok(())
}
