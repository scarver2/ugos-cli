//! Offline process contracts. No signing material, confirmation or key generation.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("grant-cli-{}-{name}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn run(&self, args: &[&str], code: i32) -> String {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ugos-grant"));
        let _ = child.env_clear();
        // Resolve before changing cwd so coverage never writes into the fixture.
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            let _ = child.env("LLVM_PROFILE_FILE", std::path::absolute(profile).unwrap());
        }
        let output = child
            .env("HOME", &self.0)
            .current_dir(&self.0)
            .stdin(Stdio::null())
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
        let (expected, silent) = if code == 0 {
            (output.stdout, output.stderr)
        } else {
            (output.stderr, output.stdout)
        };
        assert!(silent.is_empty(), "unexpected output for {args:?}");
        String::from_utf8(expected).unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn help_and_version_are_read_only() {
    let home = Home::new("help");
    let help = home.run(&["--help"], 0);
    for command in ["keygen", "public-key", "mint", "revoke"] {
        assert!(help.contains(command));
    }
    let mint = home.run(&["mint", "--help"], 0);
    for option in [
        "--created-by-request",
        "--yes-i-reviewed",
        "--max-ttl",
        "--out",
    ] {
        assert!(mint.contains(option));
    }
    assert_eq!(
        home.run(&["--version"], 0).trim(),
        concat!("ugos-grant ", env!("CARGO_PKG_VERSION"))
    );
    assert!(home.0.read_dir().unwrap().next().is_none());
}

#[test]
fn usage_errors_stop_before_file_access() {
    let home = Home::new("usage");
    for (args, expected) in [
        (&["keygen"][..], "--out"),
        (&["public-key"], "--key"),
        (&["mint", "--unknown"], "unexpected argument"),
        (&["revoke", "--list", "list"], "--nonce"),
        (
            &["revoke", "--list", "list", "--nonce", "a", "--key-id", "b"],
            "cannot be used with",
        ),
    ] {
        let error = home.run(args, 2);
        assert!(
            error.contains(expected) && error.contains("Usage:"),
            "{error}"
        );
    }
    assert!(home.0.read_dir().unwrap().next().is_none());
}

#[test]
fn mint_refuses_invalid_lifetimes_and_repository_output_before_loading_key() {
    let home = Home::new("mint");
    fs::create_dir(home.0.join(".git")).unwrap();
    for (ttl, max, expected) in [
        ("0s", "15m", "more than zero"),
        ("1d", "15m", "give a duration"),
        ("901s", "15m", "exceeds the maximum of 900 s"),
        ("1m", "3601s", "--max-ttl may be at most 3600 seconds"),
        ("1h", "1h", "inside the Git working tree"),
    ] {
        let error = home.run(
            &[
                "mint",
                "--request",
                "missing.json",
                "--principal",
                "owner",
                "--created-by-request",
                "r-0",
                "--key",
                "missing.key",
                "--ttl",
                ttl,
                "--max-ttl",
                max,
                "--out",
                "grant",
            ],
            1,
        );
        assert!(error.contains(expected), "{error}");
        assert!(!home.0.join("grant").try_exists().unwrap());
    }
}

#[cfg(unix)]
#[test]
fn public_key_refuses_unsafe_or_malformed_input_without_echoing_or_changing_it() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = Home::new("public");
    let args = ["public-key", "--key", "input"];
    assert!(home.run(&args, 1).contains("opening input"));
    let path = home.0.join("input");
    let marker = "ordinary text fixture";
    fs::write(&path, marker).unwrap();
    for (mode, expected) in [
        (0o644, "readable by others"),
        (0o600, "not a ugos-grant key file"),
    ] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let error = home.run(&args, 1);
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains(marker));
        assert_eq!(fs::read_to_string(&path).unwrap(), marker);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            mode
        );
    }
}
