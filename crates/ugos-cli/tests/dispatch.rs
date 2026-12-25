//! Exercise the compiled CLI with a synthetic login and ephemeral HTTPS server.

// Windows Known Folders ignore HOME and APPDATA overrides. Never consult
// the developer's real configuration or saved consent from this fixture.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn offline_read_dispatch() -> std::io::Result<()> {
    let status = std::process::Command::new("python3")
        .args(["-I", "tests/dispatch.py", env!("CARGO_BIN_EXE_ugos-cli")])
        .status()?;
    assert!(status.success(), "dispatch fixture exited with {status}");
    Ok(())
}
