//! Drives `usnpw mcp` the way an agent's client does.
#![allow(clippy::unwrap_used, clippy::panic)]

use serde_json::{Value, json};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Session {
    folder: PathBuf,
    /// Everything the client could have seen, on both output streams.
    transcript: String,
    replies: Vec<Value>,
}

impl Session {
    /// Sends `lines` to a server that delivers to a fresh folder, then closes its input.
    fn run(name: &str, lines: &[String]) -> Self {
        let folder = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&folder);
        let mut child = Command::new(env!("CARGO_BIN_EXE_usnpw"))
            .args(["mcp", "--secret-dir"])
            .arg(&folder)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let text = lines.join("\n") + "\n";
        let writer = std::thread::spawn(move || input.write_all(text.as_bytes()));
        let output = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        let replies = stdout.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        Self { folder, transcript: stdout + &String::from_utf8(output.stderr).unwrap(), replies }
    }

    fn files(&self) -> Vec<PathBuf> {
        std::fs::read_dir(&self.folder).unwrap().map(|entry| entry.unwrap().path()).collect()
    }
}

fn modern(id: u32, method: &str, mut params: Value) -> String {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string()
}

fn call(id: u32, tool: &str, arguments: Value) -> String {
    modern(id, "tools/call", json!({ "name": tool, "arguments": arguments }))
}

/// The stable code inside a failed tool result.
fn failure_code(reply: &Value) -> String {
    assert_eq!(reply["result"]["isError"], true, "{reply}");
    let body: Value = serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    body["error"]["code"].as_str().unwrap().to_owned()
}

#[test]
fn passwords_never_enter_the_session() {
    let session = Session::run(
        "secrets",
        &[
            modern(1, "server/discover", json!({})),
            modern(2, "tools/list", json!({})),
            call(3, "generate_credentials", json!({ "platform": "reddit", "length": 32, "every_class": true })),
            call(4, "generate_password", json!({ "length": 40 })),
            call(5, "generate_passphrase", json!({})),
        ],
    );
    assert_eq!(session.replies.len(), 5);
    let files = session.files();
    assert_eq!(files.len(), 3);
    for reply in &session.replies[2..] {
        let delivered = &reply["result"]["structuredContent"]["delivered"];
        assert_eq!(delivered["to"], "file", "{reply}");
        let path = PathBuf::from(delivered["path"].as_str().unwrap());
        let saved = std::fs::read_to_string(&path).unwrap();
        let password = saved.lines().find_map(|line| line.strip_prefix("password: ")).unwrap();
        assert!(password.len() >= 25);
        assert!(!session.transcript.contains(password));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(&session.folder).unwrap().permissions().mode() & 0o777, 0o700);
        }
    }
    let credentials = &session.replies[2]["result"]["structuredContent"];
    let saved = std::fs::read_to_string(credentials["delivered"]["path"].as_str().unwrap()).unwrap();
    assert!(saved.starts_with(&format!("username: {}\n", credentials["username"].as_str().unwrap())));
}

#[test]
fn no_argument_can_redirect_or_reveal_a_secret() {
    let attempts = ["reveal", "return_password", "path", "secret_dir", "deliver_to", "print"];
    let lines: Vec<String> = attempts
        .iter()
        .zip(1..)
        .map(|(name, id)| call(id, "generate_password", json!({ "length": 20, *name: true })))
        .collect();
    let session = Session::run("redirect", &lines);
    assert!(session.replies.iter().all(|reply| failure_code(reply) == "invalid_request"));
    assert!(session.files().is_empty());
}

#[test]
fn limits_hold_and_weak_secrets_are_refused() {
    let cases = [
        ("generate_password", json!({ "length": 8 }), "too_weak"),
        ("generate_passphrase", json!({ "words": 3 }), "too_weak"),
        ("generate_credentials", json!({ "platform": "reddit", "length": 1 }), "too_weak"),
        ("generate_password", json!({ "length": 129 }), "invalid_request"),
        ("generate_passphrase", json!({ "words": 25 }), "invalid_request"),
        ("generate_usernames", json!({ "count": 51 }), "invalid_request"),
        ("generate_usernames", json!({ "count": 0 }), "invalid_request"),
        ("generate_usernames", json!({ "platform": "myspace" }), "invalid_request"),
        ("generate_credentials", json!({}), "invalid_request"),
        ("generate_password", json!("20"), "invalid_request"),
    ];
    let lines: Vec<String> =
        cases.iter().zip(1..).map(|((tool, arguments, _), id)| call(id, tool, arguments.clone())).collect();
    let session = Session::run("limits", &lines);
    for ((tool, arguments, code), reply) in cases.iter().zip(&session.replies) {
        assert_eq!(&failure_code(reply), code, "{tool} {arguments}");
    }
    assert!(session.files().is_empty());
}

#[test]
fn calls_are_rate_limited() {
    let lines: Vec<String> = (0..61).map(|id| call(id, "generate_usernames", json!({}))).collect();
    let session = Session::run("rate", &lines);
    assert!(session.replies[..60].iter().all(|reply| reply["result"]["isError"] == false));
    assert_eq!(failure_code(&session.replies[60]), "rate_limited");
}

#[test]
fn handshake_clients_are_served() {
    let request = |id: u32, method: &str, params: Value| {
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string()
    };
    let session = Session::run(
        "legacy",
        &[
            request(1, "initialize", json!({ "protocolVersion": "2025-06-18", "capabilities": {} })),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string(),
            request(2, "ping", json!({})),
            request(3, "tools/list", json!({})),
            request(4, "tools/call", json!({ "name": "generate_usernames", "arguments": { "count": 3 } })),
        ],
    );
    assert_eq!(session.replies.len(), 4, "a notification must not be answered");
    assert_eq!(session.replies[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(session.replies[1]["result"], json!({}));
    assert_eq!(session.replies[2]["result"]["tools"].as_array().unwrap().len(), 4);
    assert_eq!(session.replies[3]["result"]["structuredContent"]["usernames"].as_array().unwrap().len(), 3);
    assert!(session.replies[3]["result"].get("resultType").is_none());
}

#[test]
fn malformed_messages_get_protocol_errors() {
    let old = json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": { "_meta": {
        "io.modelcontextprotocol/protocolVersion": "1900-01-01",
        "io.modelcontextprotocol/clientCapabilities": {}
    } } });
    let session = Session::run(
        "malformed",
        &[
            "not json".to_owned(),
            "[]".to_owned(),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }).to_string(),
            modern(4, "resources/list", json!({})),
            call(5, "run_shell", json!({})),
            old.to_string(),
        ],
    );
    let codes: Vec<i64> = session.replies.iter().map(|reply| reply["error"]["code"].as_i64().unwrap()).collect();
    assert_eq!(codes, [-32700, -32600, -32602, -32601, -32602, -32022]);
    assert_eq!(session.replies[5]["error"]["data"]["supported"], json!(["2026-07-28"]));
}
