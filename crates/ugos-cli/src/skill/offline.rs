use super::*;
use clap::{Arg, ArgAction, Command};
#[cfg(unix)]
use std::{fs, process};

#[test]
fn sections_keep_visible_arguments_and_nested_paths() {
    let mut cmd = Command::new("parent")
        .about("brief")
        .long_about("Full description")
        .arg(Arg::new("source").required(true).help("Input file"))
        .arg(Arg::new("dest"))
        .arg(Arg::new("internal").hide(true))
        .arg(Arg::new("global").long("global").global(true))
        .arg(Arg::new("private").long("private").hide(true))
        .subcommand(
            Command::new("secret")
                .hide(true)
                .subcommand(Command::new("nested")),
        )
        .subcommand(Command::new("child").about("Child help"));
    cmd.build();
    let mut out = String::new();
    command_section(&mut out, &cmd, "tool");
    assert_eq!(
        out,
        "## tool parent\n\nFull description\n\n`tool parent <SOURCE> [DEST]`\n\n- `SOURCE`: Input file\n\n## tool parent child\n\nChild help\n\n`tool parent child`\n\n\n"
    );
}

#[test]
fn options_distinguish_flags_choices_defaults_and_unnamed_arguments() {
    use clap::builder::PossibleValue;
    let mut cmd = Command::new("fixture")
        .disable_help_flag(true)
        .arg(
            Arg::new("mode")
                .short('m')
                .long("mode")
                .value_name("STYLE")
                .help("Choose mode  ")
                .value_parser([
                    PossibleValue::new("one"),
                    PossibleValue::new("legacy").hide(true),
                    PossibleValue::new("two"),
                ])
                .default_value("one"),
        )
        .arg(Arg::new("verbose").short('v').action(ArgAction::Count))
        .arg(
            Arg::new("quiet")
                .long("quiet")
                .action(ArgAction::SetTrue)
                .help("Quiet?"),
        )
        .arg(
            Arg::new("color")
                .long("no-color")
                .action(ArgAction::SetFalse),
        )
        .arg(
            Arg::new("tag")
                .long("tag")
                .action(ArgAction::Append)
                .default_values(["a", "b"]),
        )
        .arg(Arg::new("input"));
    cmd.build();
    let mut out = String::new();
    for arg in cmd.get_arguments() {
        option_line(&mut out, arg);
    }
    assert_eq!(
        out,
        "- `-m, --mode <STYLE>`: Choose mode. One of `one`, `two`. Default `one`.\n- `-v`\n- `--quiet`: Quiet?\n- `--no-color`\n- `--tag <TAG>` Default `a,b`.\n"
    );
}

#[test]
fn sentence_preserves_terminal_punctuation() {
    for text in ["Finished.", "Ready?", "Stop!", "Time (UTC)"] {
        assert_eq!(sentence(&format!("{text} \n")), text);
    }
    assert_eq!(sentence("Übertragung\t"), "Übertragung.");
}

// Re-exec rather than changing the environment of parallel tests. The child
// must create its own fresh HOME before touching any installer entry point.
#[cfg(unix)]
#[test]
fn isolated_skill_lifecycle() -> Result<()> {
    const CHILD: &str = "UGOS_SKILL_FIXTURE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let root = std::env::temp_dir().join(format!("ugos-skill-{}", process::id()));
        fs::create_dir(&root)?;
        let mut child = process::Command::new(std::env::current_exe()?);
        let _ = child.env_clear();
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            let _ = child.env("LLVM_PROFILE_FILE", std::path::absolute(profile)?);
        }
        let result = child
            .env(CHILD, "1")
            .env("HOME", root.join("home"))
            .env("XDG_CONFIG_HOME", root.join("home/config"))
            .current_dir(&root)
            .args([
                "--exact",
                "skill::offline::isolated_skill_lifecycle",
                "--nocapture",
            ])
            .output();
        fs::remove_dir_all(root)?;
        let output = result?;
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8(output.stdout)?.contains("1 passed"));
        return Ok(());
    }
    exercise_fixture()
}

#[cfg(unix)]
fn exercise_fixture() -> Result<()> {
    let home = PathBuf::from(std::env::var_os("HOME").context("fixture home")?);
    fs::create_dir(&home)?;
    let config = state_dir()?;
    assert!(config.starts_with(&home));
    hint_once(true);
    hint_once(false);
    assert!(!config.exists());
    assert_eq!(shown(&home.join("folder")), "~/folder");
    assert_eq!(shown(&home.canonicalize()?.join("folder")), "~/folder");
    let sibling = home.with_file_name("home-other");
    assert_eq!(shown(&sibling), sibling.display().to_string());
    assert!(render(Request::Status)?.contains("No AI tool with a skills folder"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&config)?.permissions().mode() & 0o777, 0o700);
    }
    assert_eq!(
        render(Request::Remove)?,
        "No copy of the skill to remove.\n"
    );
    let folder = home.join(".claude/skills");
    fs::create_dir_all(&folder)?;
    check_step_messages(&home)?;
    let target = folder.join(NAME);
    let status = render(Request::Status)?;
    for part in [
        "~/.claude/skills",
        "waiting for your consent",
        "--decline",
        "read by",
    ] {
        assert!(status.contains(part), "{status}");
    }
    let mut buf = Vec::new();
    let err = control(Request::Install { ask: true }, &mut buf)
        .err()
        .context("expected command failure")?;
    assert!(err.to_string().contains("add --yes"));
    assert!(!target.exists());
    assert!(render(Request::Decline)?.contains("1 place(s)"));
    assert!(render(Request::Decline)?.contains("0 place(s)"));
    let declined = render(Request::Status)?;
    assert!(declined.contains("declined"));
    assert!(!declined.contains("--decline"));
    let install = render(Request::Install { ask: false })?;
    assert!(install.contains("declined"));
    assert!(install.contains(": installed"));
    assert_eq!(
        fs::read_to_string(target.join("references/cli.md"))?,
        cli_reference()
    );
    assert_eq!(
        fs::read_to_string(target.join("references/mcp.md"))?,
        MCP_REFERENCE
    );
    let file = target.join("SKILL.md");
    let body = fs::read_to_string(&file)?;
    for part in [BODY.trim(), "GPL-3.0-or-later", "compatibility"] {
        assert!(body.contains(part));
    }
    assert!(render(Request::Status)?.contains("installed and up to date"));
    assert!(render(Request::Install { ask: false })?.contains("Nothing to install"));
    fs::write(&file, format!("{body}\nlocal edit"))?;
    update_quietly();
    assert!(render(Request::Status)?.contains("changed by hand; left alone"));
    assert!(render(Request::Remove)?.contains("No copy"));
    assert_eq!(fs::read_to_string(&file)?, format!("{body}\nlocal edit"));
    fs::write(&file, body)?;
    assert!(render(Request::Remove)?.contains(": removed"));
    assert!(!target.exists());
    fs::create_dir(&target)?;
    fs::write(&file, "foreign")?;
    assert!(render(Request::Status)?.contains("something else named ugos-cli"));
    assert!(render(Request::Remove)?.contains("No copy"));
    assert_eq!(fs::read_to_string(file)?, "foreign");
    Ok(())
}

#[cfg(unix)]
fn check_step_messages(home: &Path) -> Result<()> {
    let fixture = agent()?;
    let mut assessment = fixture.status()?;
    let mut step = assessment.steps.first().context("fixture step")?.clone();
    step.tools = vec!["unlisted-tool".into()];
    step.git_root = Some(home.join("repo"));
    let version = agent_skill_installer::semver::Version::new(1, 2, 3);
    for (action, message) in [
        (
            Action::Update {
                from: version.clone(),
            },
            "version 1.2.3, will be updated",
        ),
        (
            Action::Nothing(Why::Newer(version)),
            "version 1.2.3, newer than this ugos-cli; left alone",
        ),
        (Action::Nothing(Why::NotPlanned), "not installed"),
    ] {
        step.action = action;
        assert_eq!(
            describe(&step, fixture.catalog()),
            format!(
                "~/.claude/skills (read by unlisted-tool)\n    {message}\n    inside the git working tree ~/repo"
            )
        );
        assessment.steps.push(step.clone());
    }
    step.found = Found::Foreign("fixture".into());
    step.tools.clear();
    step.git_root = None;
    assert_eq!(
        describe(&step, fixture.catalog()),
        "~/.claude/skills\n    installed"
    );
    step.action = Action::Nothing(Why::Declined);
    assessment.steps.push(step);
    let actions: Vec<_> = installable(&assessment)
        .into_iter()
        .map(|s| s.action.clone())
        .collect();
    assert_eq!(actions, [Action::Install, Action::Nothing(Why::Declined)]);
    Ok(())
}

#[cfg(unix)]
fn render(request: Request) -> Result<String> {
    let mut buf = Vec::new();
    control(request, &mut buf)?;
    Ok(String::from_utf8(buf)?)
}
