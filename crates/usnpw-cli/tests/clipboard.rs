//! Uses the real clipboard and overwrites it, so these tests run only when asked for:
//! `cargo test -p usnpw-cli --test clipboard -- --ignored --test-threads=1`
#![allow(clippy::unwrap_used, clippy::panic)]

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn start(args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_usnpw"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn clipboard() -> String {
    arboard::Clipboard::new().unwrap().get_text().unwrap_or_default()
}

fn wait_for(what: &str, test: impl Fn(&str) -> bool) -> String {
    let started = Instant::now();
    loop {
        let text = clipboard();
        if test(&text) {
            return text;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "overwrites the clipboard"]
fn copied_password_is_never_printed_and_is_cleared() {
    let child = start(&["pair", "--copy", "--clear-after", "2", "-l", "33"]);
    let password = wait_for("the password was not copied", |text| text.len() == 33);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let printed = String::from_utf8(output.stdout).unwrap() + &String::from_utf8(output.stderr).unwrap();
    assert!(printed.contains("username: ") && !printed.contains(&password) && !printed.contains("password: "));
    wait_for("the password was not cleared", |text| text != password);
}

#[test]
#[ignore = "overwrites the clipboard"]
fn text_copied_later_is_left_alone() {
    let child = start(&["--copy", "--clear-after", "2", "-l", "34"]);
    wait_for("the password was not copied", |text| text.len() == 34);
    let mut mine = arboard::Clipboard::new().unwrap();
    mine.set_text("something else").unwrap();
    assert!(child.wait_with_output().unwrap().status.success());
    assert_eq!(clipboard(), "something else");
}

#[test]
#[ignore = "overwrites the clipboard"]
fn agent_password_reaches_the_clipboard_and_leaves_with_the_server() {
    let mut child = start(&["mcp"]);
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let request = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"generate_password","arguments":{"length":35},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    writeln!(input, "{request}").unwrap();
    let mut transcript = String::new();
    output.read_line(&mut transcript).unwrap();
    let reply: Value = serde_json::from_str(&transcript).unwrap();
    assert_eq!(reply["result"]["structuredContent"]["delivered"]["to"], "clipboard", "{transcript}");

    let password = wait_for("the password was not copied", |text| text.len() == 35);
    drop(input);
    output.read_to_string(&mut transcript).unwrap();
    assert!(child.wait().unwrap().success());
    child.stderr.take().unwrap().read_to_string(&mut transcript).unwrap();
    assert!(!transcript.contains(&password));
    wait_for("the password outlived the server", |text| text != password);
}
