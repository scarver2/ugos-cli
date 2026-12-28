#![allow(clippy::unwrap_used)]

use super::*;

const LONG: Duration = Duration::from_mins(1);

fn limits() -> Limits {
    Limits {
        returned: 1000,
        held: 200,
        taken: 100_000,
        elapsed: LONG,
        pause: LONG,
    }
}

/// Feed `pieces` through the same steps [`read`] takes.
fn tail_of(pieces: &[&str], stopped: &'static str, lines: usize, secrets: &[&str]) -> Log {
    let secrets: Vec<Secret> = secrets.iter().map(|s| Secret::new(s)).collect();
    let mut tail = Tail::default();
    for piece in pieces {
        tail.push(piece, limits().held);
        assert!(tail.text.len() <= 2 * limits().held, "held too much");
    }
    finish(&tail, stopped, lines, &secrets, limits().returned)
}

#[test]
fn pieces_join_into_lines_and_the_last_ones_are_kept() {
    let log = tail_of(&["on", "e\r\ntwo\nth", "ree\nfour\n"], "end", 3, &[]);
    assert_eq!(log.lines, ["two", "three", "four"]);
    assert_eq!(log.bytes, "two\nthree\nfour\n".len());
    assert!(log.truncated);
    let log = tail_of(&["one\n", "two\n"], "pause", 2, &[]);
    assert_eq!(log.lines, ["one", "two"]);
    assert!(!log.truncated);
    assert_eq!(tail_of(&[], "pause", 5, &[]).bytes, 0);
}

#[test]
fn a_long_log_keeps_only_whole_lines_from_its_end() {
    let pieces: Vec<String> = (0..500).map(|n| format!("line é {n}\n")).collect();
    let refs: Vec<&str> = pieces.iter().map(String::as_str).collect();
    let log = tail_of(&refs, "end", 1000, &[]);
    assert!(log.truncated);
    assert_eq!(log.lines.last().unwrap(), "line é 499");
    let first: usize = log.lines[0]
        .strip_prefix("line é ")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(log.lines.len(), 500 - first);
}

#[test]
fn a_line_whose_start_was_dropped_is_never_shown() {
    // The secret straddles the cut; its second half must not survive.
    let start = format!("{}hunter2-", "x".repeat(450));
    let log = tail_of(
        &[&start, "correct-horse\nnext\n"],
        "end",
        10,
        &["hunter2-correct-horse"],
    );
    assert_eq!(log.lines, ["next"]);
    assert!(log.truncated);
}

const STOPS: [&str; 5] = ["end", "pause", "byte_limit", "time_limit", "broken"];

#[test]
fn an_unfinished_last_line_is_dropped_however_the_read_stopped() {
    for stopped in STOPS {
        let log = tail_of(
            &["done\nhunter2-corr"],
            stopped,
            10,
            &["hunter2-correct-horse"],
        );
        assert_eq!(log.lines, ["done"], "{stopped}");
        assert!(log.truncated && !log.complete, "{stopped}");
        let log = tail_of(&["no break"], stopped, 10, &[]);
        assert_eq!(log.bytes, 0, "{stopped}");
        assert!(log.truncated && !log.complete, "{stopped}");
    }
}

#[test]
fn only_a_log_that_ended_and_lost_nothing_is_complete() {
    for pieces in [&[][..], &["one\n", "two\n"]] {
        for stopped in STOPS {
            let log = tail_of(pieces, stopped, 10, &[]);
            assert_eq!(log.lines.len(), pieces.len());
            assert_eq!(log.complete, stopped == "end", "{stopped}");
            let read_all = matches!(stopped, "end" | "pause");
            assert_eq!(log.truncated, !read_all, "{stopped}");
        }
    }
    let log = tail_of(&["one\n", "two\n"], "end", 1, &[]);
    assert!(log.truncated && !log.complete);
}

#[test]
fn returned_bytes_are_capped_after_cleaning() {
    // Each control character grows to three bytes; the cap counts those.
    let line = format!("{}\n", "\u{1}".repeat(100));
    let mut tail = Tail::default();
    for _ in 0..10 {
        tail.push(&line, 10_000);
    }
    let log = finish(&tail, "end", 100, &[], 1000);
    assert_eq!(log.lines.len(), 3);
    assert!(log.bytes <= 1000 && log.truncated);

    // One line longer than the cap keeps its end, on a character boundary.
    let mut tail = Tail::default();
    tail.push(&format!("{}end\n", "é".repeat(2000)), 10_000);
    let log = finish(&tail, "end", 100, &[], 1000);
    assert_eq!(log.lines.len(), 1);
    assert!(log.lines[0].ends_with("éend"));
    assert!(log.bytes <= 1000 && log.truncated);
}

#[test]
fn terminal_sequences_and_control_characters_are_neutralised() {
    assert_eq!(clean("\u{1b}[1;31mred\u{1b}[0m\tok"), "red\tok");
    assert_eq!(clean("a\u{1b}[2J\u{1b}[?25lb"), "ab");
    // Whatever is not one complete colour or cursor code keeps its text.
    assert_eq!(clean("\u{1b}]0;title\u{7}x"), "\u{fffd}]0;title\u{fffd}x");
    assert_eq!(clean("\u{1b}[31"), "\u{fffd}[31");
    assert_eq!(clean("\u{1b}[é"), "\u{fffd}[é");
    assert_eq!(
        clean("50%\r60%\u{8}\u{0}"),
        "50%\u{fffd}60%\u{fffd}\u{fffd}"
    );
    assert_eq!(clean("\u{9b}31m\u{202e}txt"), "\u{fffd}31m\u{fffd}txt");
    // Taking one out never leaves a new one behind.
    for text in ["\u{1b}\u{1b}[m[31mx", "\u{1b}[\u{1b}[m31mx"] {
        assert!(!clean(text).contains('\u{1b}'), "{text:?}");
    }
}

fn redacted(line: &str, secrets: &[&str]) -> String {
    let secrets: Vec<Secret> = secrets.iter().map(|s| Secret::new(s)).collect();
    redact(line, &secrets)
}

/// The same by brute force: mark every byte of every match.
fn redacted_slowly(line: &str, secrets: &[&str]) -> String {
    let mut covered = vec![false; line.len()];
    for secret in secrets {
        for start in 0..line.len() {
            if line.as_bytes()[start..].starts_with(secret.as_bytes()) {
                covered[start..start + secret.len()].fill(true);
            }
        }
    }
    let mut out = String::new();
    for (at, c) in line.char_indices() {
        if !covered[at] {
            out.push(c);
        } else if at == 0 || !covered[at - 1] {
            out.push_str("[redacted]");
        }
    }
    out
}

#[test]
fn overlapping_secrets_leave_no_fragment() {
    let both = ["s3cret-value", "value-long-tail"];
    for secrets in [both, [both[1], both[0]]] {
        // One runs into the other, in either order of the template.
        assert_eq!(
            redacted("a=s3cret-value-long-tail b", &secrets),
            "a=[redacted] b"
        );
        assert_eq!(
            redacted("s3cret-value value-long-tail", &secrets),
            "[redacted] [redacted]"
        );
    }
    // One inside the other, at its start, middle and end.
    for inner in ["s3cret-v", "ret-valu", "ue-long!"] {
        for secrets in [[inner, "s3cret-value-long!"], ["s3cret-value-long!", inner]] {
            assert_eq!(redacted("<s3cret-value-long!>", &secrets), "<[redacted]>");
            assert_eq!(redacted(&format!("<{inner}>"), &secrets), "<[redacted]>");
        }
    }
    // One that overlaps itself, also with characters of several bytes.
    assert_eq!(redacted("xabcabcabcabcy", &["abcabcabc"]), "x[redacted]y");
    assert_eq!(redacted("xééééééy", &["éééé"]), "x[redacted]y");
    assert_eq!(redacted("nothing here", &both), "nothing here");
}

#[test]
fn redaction_agrees_with_brute_force() {
    // Few different characters, so that values repeat, nest, overlap and
    // touch all the time. A fixed generator keeps the test repeatable.
    let mut state = 1_u32;
    let mut text = |max: usize, letters: &[char]| -> String {
        let mut next = || {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            usize::try_from(state >> 16).unwrap()
        };
        (0..=next() % max)
            .map(|_| letters[next() % letters.len()])
            .collect()
    };
    let mut replaced = 0;
    for round in 0..40_000 {
        // Long values of two letters often contain their own beginning.
        let (letters, line, value) = if round % 2 == 0 {
            (&['a', 'b', 'é'][..], 24, 5)
        } else {
            (&['a', 'b'][..], 60, 9)
        };
        let line = text(line, letters);
        let values = [(); 3].map(|()| text(value, letters));
        let values = values.each_ref().map(String::as_str);
        let expected = redacted_slowly(&line, &values);
        assert_eq!(redacted(&line, &values), expected, "{line} {values:?}");
        replaced += usize::from(expected != line);
    }
    assert!(replaced > 20_000);
}

#[test]
fn dense_overlapping_values_take_bounded_work() {
    // Every value matches at almost every byte of all the text that can be
    // held: over 100 million matches.
    let line = "a".repeat(2 * LIMITS.held);
    let values: Vec<String> = (0..MAX_REDACTED_VALUES)
        .map(|n| "a".repeat(MIN_REDACTED_LEN + n))
        .collect();
    let values: Vec<&str> = values.iter().map(String::as_str).collect();
    let start = std::time::Instant::now();
    assert_eq!(redacted(&line, &values), "[redacted]");
    // Long values that almost match everywhere are no worse.
    let near = "a".repeat(4095) + "b";
    assert_eq!(redacted(&line, &[near.as_str(); 16]), line);
    // Generous: it only has to tell linear work from work per match.
    assert!(start.elapsed() < Duration::from_secs(60));
}

#[test]
fn redaction_sees_through_colour_codes() {
    let log = tail_of(&["b=s3cret-\u{1b}[0mvalue\n"], "end", 5, &["s3cret-value"]);
    assert_eq!(log.lines, ["b=[redacted]"]);
}

fn template(value: &str) -> ProjectTemplate {
    serde_json::from_value(serde_json::json!({"services": {"web": {
        "image": "x", "environment": {"NAMED": value}, "cpu_millis": 1, "memory_mib": 6
    }}}))
    .unwrap()
}

#[test]
fn a_value_that_cannot_be_matched_reliably_is_refused_unnamed() {
    for bad in [
        "first-half\nsecond-half",
        "first-half\r\nsecond-half",
        "first-half\rsecond-half",
        "first-half\u{1b}[0msecond-half",
        "first-half\u{202e}second-half",
    ] {
        let refusal = secrets(&template(bad)).err().unwrap();
        assert_eq!(refusal.code, RefusalCode::BackendError);
        for word in ["first", "second", "NAMED"] {
            assert!(!refusal.message.contains(word), "{bad:?}");
        }
    }
    assert_eq!(values(&template("long enough")), ["long enough"]);
    assert_eq!(values(&template("short")), [""; 0]);
}

fn values(template: &ProjectTemplate) -> Vec<String> {
    let secrets = secrets(template).ok().unwrap();
    secrets
        .into_iter()
        .map(|s| String::from_utf8(s.value).unwrap())
        .collect()
}

#[test]
fn values_are_searched_once_each_and_too_many_are_refused() {
    let with = |values: &mut dyn Iterator<Item = String>| {
        let mut template = template("the-same-value");
        let web = template.services.get_mut("web").unwrap();
        web.environment = values
            .enumerate()
            .map(|(n, v)| (format!("K{n}"), v))
            .collect();
        template
    };
    let same = with(&mut (0..5000).map(|_| "the-same-value".to_owned()));
    assert_eq!(values(&same), ["the-same-value"]);

    let different = |count| with(&mut (0..count).map(|n| format!("value-{n:04}")));
    assert_eq!(
        values(&different(MAX_REDACTED_VALUES)).len(),
        MAX_REDACTED_VALUES
    );
    let refusal = secrets(&different(MAX_REDACTED_VALUES + 1)).err().unwrap();
    assert_eq!(refusal.code, RefusalCode::BackendError);
    assert!(!refusal.message.contains("value-"));
}

/// A fake log: `pieces`, then whatever `after` says.
struct Script {
    pieces: Vec<Result<Option<String>, String>>,
    delay: Duration,
    forever: Option<&'static str>,
}

impl LogSource for Script {
    async fn next(&mut self) -> Result<Option<String>, String> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if !self.pieces.is_empty() {
            return self.pieces.remove(0);
        }
        match self.forever {
            Some(text) => Ok(Some(text.to_owned())),
            None => std::future::pending().await,
        }
    }
}

/// Read `script` within `limits`, and fail rather than hang if it never ends.
fn run(script: Option<Script>, limits: &Limits) -> Result<Log, ()> {
    run_with(script, &[], limits)
}

fn run_with(script: Option<Script>, secrets: &[Secret], limits: &Limits) -> Result<Log, ()> {
    let open = async {
        match script {
            Some(s) => Ok(s),
            None => std::future::pending().await,
        }
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            timeout(Duration::from_secs(20), read(open, 100, secrets, limits))
                .await
                .unwrap()
        })
}

fn script(pieces: Vec<Result<Option<String>, String>>) -> Script {
    Script {
        pieces,
        delay: Duration::ZERO,
        forever: None,
    }
}

#[test]
fn an_endless_log_stops_at_the_byte_limit() {
    let endless = Script {
        forever: Some("0123456789\n"),
        ..script(vec![])
    };
    let log = run(Some(endless), &limits()).ok().unwrap();
    assert_eq!(log.stopped, "byte_limit");
    assert!(log.truncated && log.bytes <= limits().returned);
}

#[test]
fn a_busy_log_stops_at_the_time_limit() {
    let short = Limits {
        elapsed: Duration::from_millis(60),
        // Far more than arrives in that time, yet not endless.
        taken: 64 * 1024 * 1024,
        ..limits()
    };
    // Once with a wait between pieces, once with a piece always ready.
    for delay in [Duration::from_millis(5), Duration::ZERO] {
        let busy = Script {
            delay,
            forever: Some("tick\n"),
            ..script(vec![])
        };
        let log = run(Some(busy), &short).ok().unwrap();
        assert_eq!(log.stopped, "time_limit");
        assert!(log.truncated);
        assert_eq!(log.lines[0], "tick");
    }
}

#[test]
fn a_log_that_never_opens_fails_at_the_time_limit() {
    let short = Limits {
        elapsed: Duration::from_millis(20),
        ..limits()
    };
    assert!(run(None, &short).is_err());
}

#[test]
fn a_secret_split_by_the_stop_is_never_shown_in_part() {
    let start = || Ok(Some("ok\ntoken=hunter2-corr".to_owned()));
    let secret = [Secret::new("hunter2-correct-horse")];
    let quick = Limits {
        pause: Duration::from_millis(20),
        ..limits()
    };
    let small = Limits {
        taken: 10,
        ..limits()
    };
    let rest = || Ok(Some("ect-horse\n".to_owned()));
    for (pieces, limits, stopped) in [
        (vec![start()], &quick, "pause"),
        (vec![start(), Ok(None)], &limits(), "end"),
        (vec![start(), rest()], &small, "byte_limit"),
    ] {
        let log = run_with(Some(script(pieces)), &secret, limits)
            .ok()
            .unwrap();
        assert_eq!(log.stopped, stopped);
        assert_eq!(log.lines, ["ok"], "{stopped}");
        assert!(log.truncated && !log.complete, "{stopped}");
    }
}

#[test]
fn only_the_end_completes_the_read() {
    let piece = || Ok(Some("a\n".to_owned()));
    let quick = Limits {
        pause: Duration::from_millis(20),
        ..limits()
    };
    let log = run(Some(script(vec![piece()])), &quick).ok().unwrap();
    assert_eq!((log.stopped, log.truncated), ("pause", false));
    assert!(!log.complete);
    let log = run(Some(script(vec![piece(), Ok(None)])), &limits())
        .ok()
        .unwrap();
    assert_eq!((log.stopped, log.truncated), ("end", false));
    assert!(log.complete);
}

#[test]
fn a_broken_log_returns_what_arrived_or_fails() {
    let broken = || Err("said something".to_owned());
    let log = run(
        Some(script(vec![Ok(Some("a\n".to_owned())), broken()])),
        &limits(),
    )
    .ok()
    .unwrap();
    assert_eq!((log.stopped, log.truncated), ("broken", true));
    assert_eq!(log.lines, ["a"]);
    assert!(run(Some(script(vec![broken()])), &limits()).is_err());
}

#[test]
fn a_full_answer_fits_what_the_front_ends_accept() {
    // Worst case: every returned byte needs escaping, one line each.
    let escaped = LIMITS.returned * 2 + 64 * crate::action::MAX_LOG_LINES as usize;
    assert!(((escaped + 4096) as u64) < crate::transport::MAX_RESPONSE);
}
