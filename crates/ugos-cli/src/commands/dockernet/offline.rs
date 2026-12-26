use super::super::docker_fixture::client;
use super::*;
use anyhow::Context as _;

#[tokio::test]
async fn unrelated_actions_are_rejected() -> Result<()> {
    let mut out = Vec::new();
    let err = run(
        &client()?,
        &DockerAction::TerminalLs {
            id: "fixture".into(),
        },
        OutputFormat::Table,
        &mut out,
    )
    .await
    .err()
    .context("expected command failure")?;
    assert_eq!(err.to_string(), "not a network or update command");
    assert_eq!(out, b"");
    Ok(())
}

#[tokio::test]
async fn empty_change_is_refused_before_transport() -> Result<()> {
    let c = client()?;
    for fmt in [OutputFormat::Table, OutputFormat::Json] {
        let mut out = Vec::new();
        let err = run(
            &c,
            &DockerAction::UpdatesSet {
                reminder: None,
                plan: None,
                time: None,
            },
            fmt,
            &mut out,
        )
        .await
        .err()
        .context("expected command failure")?;
        assert!(err.to_string().contains("nothing to change"));
        assert_eq!(out, b"");
    }
    Ok(())
}

#[tokio::test]
async fn failed_reads_emit_neither_results_nor_success_messages() -> Result<()> {
    let c = client()?;
    for action in [
        DockerAction::NetworkLs,
        DockerAction::NetworkShow {
            name: "fixture".into(),
        },
        DockerAction::NetworkCheck,
        DockerAction::Updates,
        DockerAction::UpdatesSet {
            reminder: Some(OnOff::Off),
            plan: Some(OnOff::On),
            time: Some("10:30".into()),
        },
    ] {
        for fmt in [OutputFormat::Table, OutputFormat::Json] {
            let mut out = Vec::new();
            let err = run(&c, &action, fmt, &mut out)
                .await
                .err()
                .context("expected command failure")?;
            assert!(format!("{err:#}").contains("IPv6"), "{err:#}");
            assert_eq!(out, b"");
        }
    }
    Ok(())
}
