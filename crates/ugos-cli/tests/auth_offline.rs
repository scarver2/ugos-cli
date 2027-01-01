//! Exercise CLI configuration and failures before TLS or session lookup.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{env, fs};

use anyhow::Result;

fn run(args: &[&str], vars: &[(&str, &str)], code: i32) -> Result<String> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let home = env::temp_dir().join(format!(
        "ugos-auth-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&home)?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ugos-cli"));
    let _ = cmd
        .env_clear()
        .current_dir(&home)
        .env("HOME", &home)
        .envs(vars.iter().copied());
    if let Some(profile) = env::var_os("LLVM_PROFILE_FILE")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        let _ = cmd.env("LLVM_PROFILE_FILE", profile);
    }
    // Command::output closes stdin, so password reads encounter EOF.
    let result = cmd.args(args).output();
    fs::remove_dir_all(home)?;
    let output = result?;
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    if code == 0 {
        assert!(stderr.is_empty(), "{stderr}");
        Ok(stdout)
    } else {
        assert!(stdout.is_empty(), "{stdout}");
        Ok(stderr)
    }
}

const HOST: (&str, &str) = ("UGOS_HOST", "offline.invalid");
const USER: (&str, &str) = ("UGOS_USER", "fixture");
const PASSWORD_REQUIRED: &str = "Error: --password, --password-stdin or UGOS_PASSWORD required\n";

#[test]
fn target_and_username_are_required_before_password() -> Result<()> {
    assert_eq!(
        run(&["doctor"], &[], 1)?,
        "Error: --host or UGOS_HOST required\n"
    );
    assert_eq!(
        run(&["doctor"], &[HOST, ("UGOS_USERNAME", "")], 1)?,
        "Error: --user, UGOS_USER or UGOS_USERNAME required\n"
    );
    for key in ["UGOS_USER", "UGOS_USERNAME"] {
        assert_eq!(
            run(&["doctor"], &[HOST, (key, "fixture")], 1)?,
            PASSWORD_REQUIRED
        );
    }
    Ok(())
}

#[test]
fn target_flags_and_environment_port_are_validated() -> Result<()> {
    let vars = [("UGOS_PORT", "65536")];
    let error = run(&["doctor"], &vars, 2)?;
    assert!(
        error.contains("65536") && error.contains("--port"),
        "{error}"
    );
    assert_eq!(
        run(
            &[
                "doctor", "--host", HOST.1, "--user", USER.1, "--port", "9443"
            ],
            &[],
            1
        )?,
        PASSWORD_REQUIRED
    );
    Ok(())
}

#[test]
fn stdin_overrides_environment_but_conflicts_with_explicit_password() -> Result<()> {
    assert_eq!(
        run(
            &["--password-stdin", "doctor"],
            &[HOST, USER, ("UGOS_PASSWORD", "synthetic")],
            1
        )?,
        "Error: --password-stdin read an empty line\n"
    );
    assert_eq!(
        run(
            &["--password", "synthetic", "--password-stdin", "doctor"],
            &[HOST, USER],
            1
        )?,
        "Error: --password and --password-stdin cannot be combined\n"
    );
    Ok(())
}

#[test]
fn password_and_download_cannot_share_stdin() -> Result<()> {
    assert_eq!(
        run(
            &["--password-stdin", "download", "add", "--url-stdin"],
            &[HOST, USER],
            1
        )?,
        "Error: --password-stdin and another stdin flag both read stdin\n"
    );
    Ok(())
}

#[test]
fn help_succeeds_without_target_and_hides_secrets() -> Result<()> {
    let help = run(
        &["--help"],
        &[
            ("UGOS_PASSWORD", "synthetic-pass"),
            ("UGOS_OTP", "synthetic-code"),
        ],
        0,
    )?;
    assert!(help.contains("--password-stdin") && help.contains("--otp"));
    assert!(!help.contains("synthetic-"));
    Ok(())
}
