//! Drives the built `usnpw` command.
#![allow(clippy::unwrap_used, clippy::panic)]

use serde_json::Value;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_usnpw")).args(args).output().unwrap()
}

fn stdout(args: &[&str]) -> String {
    let output = run(args);
    assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

/// Runs a request that must be refused, and returns its message.
fn refusal(args: &[&str]) -> String {
    let output = run(args);
    assert_eq!(output.status.code(), Some(2), "{args:?}");
    assert!(output.stdout.is_empty(), "{args:?}");
    String::from_utf8(output.stderr).unwrap()
}

fn json(args: &[&str]) -> Value {
    serde_json::from_str(&stdout(args)).unwrap()
}

#[test]
fn every_documented_command_runs() {
    let docs = [
        include_str!("../../../README.md"),
        include_str!("../../../docs/ADVANCED_USAGE.md"),
        include_str!("../../../docs/SETUP.md"),
        include_str!("../../../docs/JSON_OUTPUT.md"),
    ];
    let mut ran = 0;
    // Odd-numbered pieces between fences are code blocks.
    let blocks = docs.iter().flat_map(|doc| doc.split("```").skip(1).step_by(2));
    for line in blocks.flat_map(str::lines) {
        // These need a client, a clipboard or a passphrase, and have tests of their own.
        let command = line == "usnpw" || line.starts_with("usnpw ");
        let special = ["usnpw mcp", "usnpw decrypt", "--copy", "--export", "<"];
        if command && !special.iter().any(|part| line.contains(part)) {
            let args: Vec<&str> = line.split_whitespace().skip(1).collect();
            assert!(!stdout(&args).trim().is_empty(), "{line}");
            ran += 1;
        }
    }
    assert!(ran >= 10, "found only {ran} commands");
}

#[test]
fn bare_command_prints_a_pair() {
    let text = stdout(&[]);
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() == 2 && lines[0].starts_with("username: ") && lines[1].starts_with("password: "), "{lines:?}");
}

#[test]
fn python_password_flags_still_work() {
    let line = |args: &[&str]| stdout(args).trim_end_matches(['\r', '\n']).to_owned();
    assert_eq!(line(&["-l", "30"]).len(), 30);
    assert_eq!(stdout(&["pw", "-n", "3"]).lines().count(), 3);
    assert_eq!(stdout(&["PASS", "--cou", "2"]).lines().count(), 2, "shortened flags");
    assert!(line(&["--charset", "ab", "-l", "90"]).chars().all(|ch| "ab".contains(ch)));
    assert!(line(&["--symbols", "-_", "-l", "4000"]).contains('-'));
    assert!(line(&["--no-symbols", "-l", "300"]).chars().all(|ch| ch.is_ascii_alphanumeric()));
    assert_eq!(line(&["--max-entropy", "--group", "4"]).len(), 86);
    assert_eq!(line(&["--format", "hex", "--bits", "128"]).len(), 32);
    assert_eq!(line(&["--format", "sha3_256", "--out-enc", "base64"]).len(), 44);
    assert_eq!(line(&["--format", "bip39", "--words", "12", "--delim", "/"]).split('/').count(), 12);
    assert_eq!(line(&["--format", "bip39", "--bip39-wordlist", "bip39_en.txt"]).split(' ').count(), 24);
    assert_eq!(line(&["-l", "10", "--group", "4", "--group-sep", ":", "--group-pad", "~"]).len(), 14);
    for format in ["base64", "base64url", "crock32", "crock32check", "base58", "base58check", "uuid", "sha256"] {
        assert!(line(&["--format", format]).len() >= 32, "{format}");
    }
    for format in ["sha512", "sha3_512", "blake2b", "blake2s"] {
        assert!(line(&["--format", format]).len() >= 64, "{format}");
    }
    assert!(line(&["-l", "20", "--meta"]).ends_with("\t[entropy=128.188 bits quality=excellent]"));
}

#[test]
fn python_username_flags_still_work() {
    let args = "username -n 30 --profile reddit --min-len 6 --max-len 12 --disallow-prefix s --disallow-prefix t \
                --disallow-substring a --no-leading-digit --max-scheme-pct 0.5 --history 5 --pool-scale 6 \
                --initials-weight 0.5 --allow-token-reuse";
    let text = stdout(&args.split_whitespace().collect::<Vec<_>>());
    assert_eq!(text.lines().count(), 30);
    for name in text.lines() {
        assert!((6..=12).contains(&name.len()) && !name.to_lowercase().contains('a'), "{name}");
        assert!(!name.to_lowercase().starts_with(['s', 't', '1', '2']), "{name}");
    }
    let meta = stdout(&["users", "-n", "1", "--show-meta", "--allow-leading-digit"]);
    assert!(meta.contains("\t[") && meta.contains("] sep='") && meta.contains("' case='"), "{meta}");
}

#[test]
fn new_generation_options_work() {
    for _ in 0..20 {
        let password = stdout(&["-l", "4", "--every-class"]);
        let password = password.trim_end();
        let has = |test: fn(&char) -> bool| password.chars().any(|ch| test(&ch));
        assert!(has(char::is_ascii_lowercase) && has(char::is_ascii_uppercase) && has(char::is_ascii_digit));
        assert!(password.chars().any(|ch| !ch.is_ascii_alphanumeric()));
    }
    assert!(!stdout(&["-l", "2000", "--no-lookalikes"]).contains(['0', 'O', 'o', '1', 'l', 'I']));
    assert_eq!(stdout(&["passphrase"]).trim_end().split('-').count(), 7);
    assert_eq!(stdout(&["passphrase", "-w", "9", "--delim", "."]).trim_end().split('.').count(), 9);

    let pair = json(&["pair", "--profile", "x", "--every-class", "--json"]);
    assert_eq!(pair["results"][0]["password"].as_str().unwrap().len(), 20);
    let username = pair["results"][0]["username"].as_str().unwrap();
    assert!(username.len() <= 15 && username.chars().all(|ch| matches!(ch, 'a'..='z' | '0'..='9' | '_')), "{username}");
}

#[test]
fn json_documents_have_the_documented_shape() {
    for (args, kind, count) in [
        (vec!["-n", "3", "--json"], "password", 3),
        (vec!["passphrase", "--json"], "passphrase", 1),
        (vec!["username", "--json"], "username", 10),
        (vec!["pair", "--json"], "pair", 1),
    ] {
        let document = json(&args);
        assert_eq!(document["schema_version"], 1);
        assert_eq!(document["kind"], kind);
        assert_eq!(document["results"].as_array().unwrap().len(), count);
        assert_eq!(document["copied"], false);
        assert_eq!(document["warnings"], Value::Array(vec![]));
        assert_eq!(document["entropy_bits"].is_number(), kind != "username");
    }
    let weak = json(&["-l", "8", "--json"]);
    assert!(weak["warnings"][0].as_str().unwrap().starts_with("weak secret"));

    let error: Value = serde_json::from_str(&refusal(&["-n", "0", "--json"])).unwrap();
    assert_eq!(error["schema_version"], 1);
    assert_eq!(error["error"]["code"], "invalid_request");
}

#[test]
fn weak_settings_warn_on_stderr_only() {
    let output = run(&["--format", "sha512", "--bytes", "1"]);
    assert!(output.status.success());
    assert_eq!(output.stdout.trim_ascii_end().len(), 128);
    assert!(
        String::from_utf8(output.stderr).unwrap().contains("warning: weak secret: these settings give about 8 bits")
    );
}

#[test]
fn bad_requests_exit_with_2_and_print_nothing() {
    for args in [
        vec!["usernmae"],
        vec!["-n", "0"],
        vec!["-n", "2", "--copy"],
        vec!["--bits", "129", "--format", "hex"],
        vec!["--group", "4", "--group-pad", "ab"],
        vec!["--format", "hex", "--every-class"],
        vec!["-l", "3", "--every-class"],
        vec!["username", "--profile", "myspace"],
        vec!["username", "--history", "0"],
        vec!["passphrase", "--delim", ""],
    ] {
        assert!(!refusal(&args).is_empty(), "{args:?}");
    }
    assert!(refusal(&["--format", "bip39", "--bip39-wordlist", "mine.txt"]).contains("built in"));
}

#[test]
fn version_help_and_completions_print() {
    assert_eq!(stdout(&["--version"]).trim_end(), concat!("usnpw ", env!("CARGO_PKG_VERSION")));
    assert!(stdout(&["--help"]).contains("passphrase"));
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        assert!(stdout(&["completions", shell]).contains("every-class"), "{shell}");
    }
}
