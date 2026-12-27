//! Encrypted export and `usnpw decrypt`, through the real command.
#![allow(clippy::unwrap_used, clippy::panic)]

use serde_json::Value;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const PASSPHRASE: &str = "correct horse battery";

fn run(args: &[&str], file: &Path, passphrase: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_usnpw"))
        .args(args)
        .arg(file)
        .arg("--passphrase-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The command may refuse before reading its input.
    let _ = child.stdin.take().unwrap().write_all(format!("{passphrase}\n").as_bytes());
    child.wait_with_output().unwrap()
}

#[test]
fn exports_open_again_and_are_never_printed() {
    let folder = tempfile::tempdir().unwrap();
    let text = folder.path().join("pair.age");
    let output = run(&["pair", "--profile", "github", "--export"], &text, PASSPHRASE);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.stdout.is_empty());
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1);

    let opened = String::from_utf8(run(&["decrypt"], &text, PASSPHRASE).stdout).unwrap();
    let password = opened.lines().nth(1).unwrap().strip_prefix("password: ").unwrap();
    assert!(opened.starts_with("username: ") && password.len() == 20, "{opened}");
    assert!(!String::from_utf8(output.stderr).unwrap().contains(password));

    let json = folder.path().join("many.age");
    assert!(run(&["-n", "500", "--json", "--export"], &json, PASSPHRASE).status.success());
    let opened: Value = serde_json::from_slice(&run(&["decrypt"], &json, PASSPHRASE).stdout).unwrap();
    assert_eq!(opened["results"].as_array().unwrap().len(), 500);
}

#[test]
fn damaged_files_and_wrong_passphrases_print_no_contents() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("a.age");
    assert!(run(&["-n", "2000", "-l", "60", "--export"], &path, PASSPHRASE).status.success());
    let file = std::fs::read(&path).unwrap();
    assert!(file.len() > 70_000, "the file must span two chunks for a partial read to be possible");

    let refused = |name: &str, contents: &[u8], passphrase: &str, code: &str| {
        let path = folder.path().join(name);
        std::fs::write(&path, contents).unwrap();
        let output = run(&["decrypt"], &path, passphrase);
        assert!(!output.status.success(), "{name}");
        assert!(output.stdout.is_empty(), "{name} printed {} bytes", output.stdout.len());
        assert!(String::from_utf8(output.stderr).unwrap().starts_with(code), "{name}");
    };
    let mut changed = file.clone();
    *changed.last_mut().unwrap() ^= 1;
    refused("changed", &changed, PASSPHRASE, "unreadable_file");
    refused("cut", &file[..file.len() - 1], PASSPHRASE, "unreadable_file");
    refused("wrong", &file, "incorrect horse battery", "wrong_passphrase");
    refused("other", b"hello", PASSPHRASE, "unreadable_file");
}

#[test]
fn unsafe_exports_are_refused_and_leave_nothing() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("a.age");
    assert_eq!(run(&["--export"], &path, "short").status.code(), Some(2));
    assert!(!path.exists());
    std::fs::write(&path, "mine").unwrap();
    assert_eq!(run(&["--export"], &path, PASSPHRASE).status.code(), Some(2));
    assert_eq!(std::fs::read(&path).unwrap(), b"mine");
    let both = run(&["--copy", "--export"], &folder.path().join("b.age"), PASSPHRASE);
    assert_eq!(both.status.code(), Some(2));
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1);
}
