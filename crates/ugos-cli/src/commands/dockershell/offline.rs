use super::super::docker_fixture::client;
use super::*;
use anyhow::Context as _;

#[test]
fn exec_text_is_verbatim_even_before_failure() -> Result<()> {
    for exit_code in [0, 17, -1] {
        let result = dockerterm::ExecResult {
            output: "λ\r\npartial\0".into(),
            exit_code,
        };
        let mut out = Vec::new();
        let status = exec_out(&mut out, &result, OutputFormat::Table);
        assert_eq!(out, result.output.as_bytes());
        if exit_code == 0 {
            status?;
        } else {
            assert_eq!(
                status
                    .err()
                    .context("expected command failure")?
                    .to_string(),
                format!("the command exited with status {exit_code}")
            );
        }
    }
    Ok(())
}

#[test]
fn exec_json_retains_failure_as_data() -> Result<()> {
    let result = dockerterm::ExecResult {
        output: "\"error\"\n".into(),
        exit_code: 127,
    };
    let mut out = Vec::new();
    exec_out(&mut out, &result, OutputFormat::Json)?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&out)?,
        serde_json::json!({"output":"\"error\"\n","exit_code":127})
    );
    Ok(())
}

#[test]
fn exec_propagates_write_failure_before_exit_status() -> Result<()> {
    let result = dockerterm::ExecResult {
        output: "text".into(),
        exit_code: 1,
    };
    for fmt in [OutputFormat::Table, OutputFormat::Json] {
        let err = exec_out(&mut std::io::Cursor::new([0_u8; 0]), &result, fmt)
            .err()
            .context("expected command failure")?;
        assert!(!err.to_string().contains("exited"));
    }
    Ok(())
}

#[test]
fn editing_navigation_and_repeat_sequences() {
    use KeyCode::{
        BackTab, Delete, Down, End, Esc, Home, Insert, Left, PageDown, PageUp, Right, Tab, Up,
    };
    for (code, expected) in [
        (Tab, "\t"),
        (Esc, "\x1b"),
        (BackTab, "\x1b[Z"),
        (Left, "\x1b[D"),
        (Right, "\x1b[C"),
        (Up, "\x1b[A"),
        (Down, "\x1b[B"),
        (Home, "\x1b[H"),
        (End, "\x1b[F"),
        (PageUp, "\x1b[5~"),
        (PageDown, "\x1b[6~"),
        (Insert, "\x1b[2~"),
        (Delete, "\x1b[3~"),
    ] {
        let mut key = KeyEvent::new(code, KeyModifiers::NONE);
        key.kind = KeyEventKind::Repeat;
        assert_eq!(key_text(&key).as_deref(), Some(expected));
    }
}

#[test]
fn control_is_ascii_only_and_precedes_alt() {
    let ctrl = KeyModifiers::CONTROL;
    let alt = KeyModifiers::ALT;
    for (c, mods, want) in [
        ('A', ctrl, "\x01"),
        ('z', ctrl | alt, "\x1a"),
        ('é', ctrl, "é"),
        ('界', alt, "\x1b界"),
        ('9', ctrl, "9"),
    ] {
        assert_eq!(
            key_text(&KeyEvent::new(KeyCode::Char(c), mods)).as_deref(),
            Some(want)
        );
    }
}

#[tokio::test]
async fn explicit_shell_and_wrong_actions_need_no_transport() -> Result<()> {
    let client = client()?;
    let shell = "/fixture/sh".to_owned();
    assert_eq!(shell_of(&client, Some(&shell)).await?, shell);
    let mut out = Vec::new();
    let action = DockerAction::NetworkLs;
    assert_eq!(
        run(&client, &action, OutputFormat::Table, &mut out)
            .await
            .err()
            .context("expected command failure")?
            .to_string(),
        "not a terminal command"
    );
    assert_eq!(
        exec(&client, &action, OutputFormat::Json, &mut out)
            .await
            .err()
            .context("expected command failure")?
            .to_string(),
        "not an exec command"
    );
    assert_eq!(out, b"");
    Ok(())
}
