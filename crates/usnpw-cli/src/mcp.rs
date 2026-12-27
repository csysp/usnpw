//! Model Context Protocol server for AI agents, over standard input and output only.
//!
//! Serves revision 2026-07-28, where every request carries its protocol version, and the earlier revisions that
//! open with an `initialize` handshake. Secrets never enter a reply: [`Delivery`] hands them to the person, who
//! chose where when starting the server.

use crate::args::McpArgs;
use crate::failure::Failure;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use usnpw_clipboard::TimedClipboard;
use usnpw_core::{
    DEFAULT_PASSPHRASE_WORDS, DEFAULT_SYMBOLS, Encoding, Format, PLATFORMS, PasswordRequest, Platform, Secret,
    UsernameRequest, WEAK_ENTROPY_BITS, generate_passwords, generate_usernames,
};
use zeroize::Zeroizing;

const MODERN: &str = "2026-07-28";
/// Handshake revisions, newest first.
const LEGACY: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED_VERSION: i64 = -32022;

const MAX_LINE: u64 = 64 * 1024;
const MAX_USERNAMES: usize = 50;
const MAX_LENGTH: usize = 128;
const MAX_WORDS: usize = 24;
const MAX_CALLS: usize = 60;
const CALL_WINDOW: Duration = Duration::from_secs(60);

const INSTRUCTIONS: &str = "Generates usernames, passwords and passphrases on the user's computer. \
You never receive a password or passphrase: each one goes to the user's clipboard or to a private file, and the \
result says which. Tell the user where it is. Do not read the clipboard or that file.";

/// Where secrets go. Chosen by the person who starts the server; no tool can change it.
enum Delivery {
    Clipboard { clipboard: TimedClipboard, clear_after: u64 },
    Folder(PathBuf),
}

impl Delivery {
    fn new(args: &McpArgs) -> Result<Self, Failure> {
        let Some(folder) = &args.secret_dir else {
            let clipboard = TimedClipboard::new(Duration::from_secs(args.clear_after));
            clipboard.clear_on_signals()?;
            return Ok(Self::Clipboard { clipboard, clear_after: args.clear_after });
        };
        let failed = |error: io::Error| {
            Failure::environment("folder_unavailable", format!("could not use {}: {error}", folder.display()))
        };
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(folder).map_err(failed)?;
        Ok(Self::Folder(folder.canonicalize().map_err(failed)?))
    }

    /// Hands over one secret and returns the facts the agent may know about it.
    fn deliver(&self, username: Option<&str>, secret: Secret) -> Result<Value, Failure> {
        match self {
            Self::Clipboard { clipboard, clear_after } => {
                clipboard.copy(Zeroizing::new(secret.expose().to_owned()))?;
                Ok(json!({ "to": "clipboard", "clears_after_seconds": clear_after }))
            }
            Self::Folder(folder) => {
                let path = write_private(folder, username, &secret).map_err(|error| {
                    Failure::environment("folder_unavailable", format!("could not write the secret file: {error}"))
                })?;
                Ok(json!({ "to": "file", "path": path.to_string_lossy() }))
            }
        }
    }
}

fn write_private(folder: &Path, username: Option<&str>, secret: &Secret) -> io::Result<PathBuf> {
    let mut id = [0; 8];
    usnpw_core::Random::new(usnpw_core::OsRandom).bytes(&mut id).map_err(io::Error::other)?;
    let id = Encoding::Hex.encode(&id).map_err(io::Error::other)?;
    let path = folder.join(format!("usnpw-{}.txt", id.expose()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&path)?;
    if let Some(username) = username {
        writeln!(file, "username: {username}")?;
    }
    writeln!(file, "password: {}", secret.expose())?;
    file.sync_all()?;
    Ok(path)
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct UsernameInput {
    platform: String,
    count: usize,
    min_length: usize,
    max_length: usize,
}

impl Default for UsernameInput {
    fn default() -> Self {
        Self { platform: "generic".to_owned(), count: 1, min_length: 8, max_length: 16 }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PasswordInput {
    length: usize,
    symbols: bool,
    every_class: bool,
}

impl Default for PasswordInput {
    fn default() -> Self {
        Self { length: 20, symbols: true, every_class: false }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PassphraseInput {
    words: usize,
}

impl Default for PassphraseInput {
    fn default() -> Self {
        Self { words: DEFAULT_PASSPHRASE_WORDS }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsInput {
    platform: String,
    #[serde(default = "default_length")]
    length: usize,
    #[serde(default = "default_symbols")]
    symbols: bool,
    #[serde(default)]
    every_class: bool,
}

fn default_length() -> usize {
    20
}

fn default_symbols() -> bool {
    true
}

fn parse<T: DeserializeOwned>(arguments: Value) -> Result<T, Failure> {
    serde_json::from_value(arguments).map_err(|error| Failure::invalid(error.to_string()))
}

fn at_most(name: &str, value: usize, limit: usize) -> Result<(), Failure> {
    if value > limit {
        return Err(Failure::invalid(format!("{name} must be {limit} or less")));
    }
    Ok(())
}

fn usernames(input: &UsernameInput) -> Result<Vec<String>, Failure> {
    at_most("count", input.count, MAX_USERNAMES)?;
    let platform = Platform::by_name(&input.platform).ok_or_else(|| {
        Failure::invalid(format!("platform must be one of: {}", PLATFORMS.map(|p| p.name).join(", ")))
    })?;
    let request = UsernameRequest {
        count: input.count,
        min_len: input.min_length,
        max_len: input.max_length,
        platform,
        ..Default::default()
    };
    Ok(generate_usernames(&request)?.records.into_iter().map(|record| record.username).collect())
}

/// Generates one secret, refusing settings an attacker could guess. Text the agent has read may be steering it.
fn secret(format: Format) -> Result<(Secret, f64), Failure> {
    let mut result = generate_passwords(&PasswordRequest::new(format))?;
    if result.is_weak() {
        return Err(Failure {
            code: "too_weak",
            message: format!(
                "these settings give about {:.0} bits of entropy and agents need at least {WEAK_ENTROPY_BITS}. \
                 Ask for a longer one",
                result.entropy_bits
            ),
            exit: 2,
        });
    }
    Ok((result.secrets.swap_remove(0), result.entropy_bits))
}

fn password(input: &PasswordInput) -> Result<(Secret, f64), Failure> {
    at_most("length", input.length, MAX_LENGTH)?;
    let mut format = Format::password(input.length, if input.symbols { DEFAULT_SYMBOLS } else { "" });
    if let Format::Characters { every_class, .. } = &mut format {
        *every_class = input.every_class;
    }
    secret(format)
}

fn tools() -> Value {
    let platforms = PLATFORMS.map(|platform| platform.name);
    let platform = json!({ "type": "string", "enum": platforms, "description": "Whose username rules to follow" });
    let length = json!({ "type": "integer", "minimum": 1, "maximum": MAX_LENGTH, "default": 20 });
    let symbols = json!({ "type": "boolean", "default": true, "description": "Include symbols" });
    let every_class = json!({
        "type": "boolean", "default": false,
        "description": "Require a lowercase letter, an uppercase letter, a digit, and a symbol if symbols are on"
    });
    let entropy = json!({ "type": "number", "description": "Strength of the settings in bits" });
    let delivered = json!({
        "type": "object",
        "description": "Where the user will find the secret",
        "properties": {
            "to": { "type": "string", "enum": ["clipboard", "file"] },
            "clears_after_seconds": { "type": "integer" },
            "path": { "type": "string" }
        },
        "required": ["to"],
        "additionalProperties": false
    });
    let tool = |name: &str, title: &str, description: &str, input: Value, required: Value, output: Value| {
        let keys: Vec<String> = output.as_object().map(|map| map.keys().cloned().collect()).unwrap_or_default();
        let writes = keys.iter().any(|key| key == "delivered");
        json!({
            "name": name,
            "title": title,
            "description": description,
            "inputSchema": {
                "type": "object", "properties": input, "required": required, "additionalProperties": false
            },
            "outputSchema": {
                "type": "object", "properties": output, "required": keys, "additionalProperties": false
            },
            // Delivering a secret replaces whatever was on the user's clipboard.
            "annotations": {
                "readOnlyHint": !writes, "destructiveHint": writes, "idempotentHint": false, "openWorldHint": false
            }
        })
    };
    json!([
        tool(
            "generate_credentials",
            "Generate username and password",
            "Create a username and password for one platform. Returns the username. The password goes straight to \
             the user and is not returned.",
            json!({ "platform": platform, "length": length, "symbols": symbols, "every_class": every_class }),
            json!(["platform"]),
            json!({ "username": { "type": "string" }, "entropy_bits": entropy, "delivered": delivered }),
        ),
        tool(
            "generate_passphrase",
            "Generate passphrase",
            "Create a passphrase of random words. It goes straight to the user and is not returned.",
            json!({ "words": {
                "type": "integer", "minimum": 1, "maximum": MAX_WORDS, "default": DEFAULT_PASSPHRASE_WORDS
            } }),
            json!([]),
            json!({ "entropy_bits": entropy, "delivered": delivered }),
        ),
        tool(
            "generate_password",
            "Generate password",
            "Create a random password. It goes straight to the user and is not returned.",
            json!({ "length": length, "symbols": symbols, "every_class": every_class }),
            json!([]),
            json!({ "entropy_bits": entropy, "delivered": delivered }),
        ),
        tool(
            "generate_usernames",
            "Generate usernames",
            "Create random usernames that follow a platform's rules. Does not check whether they are taken.",
            json!({
                "platform": platform,
                "count": { "type": "integer", "minimum": 1, "maximum": MAX_USERNAMES, "default": 1 },
                "min_length": { "type": "integer", "minimum": 1, "default": 8 },
                "max_length": { "type": "integer", "minimum": 1, "default": 16 }
            }),
            json!([]),
            json!({ "usernames": { "type": "array", "items": { "type": "string" } } }),
        )
    ])
}

struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), data: None }
    }
}

struct Server {
    delivery: Delivery,
    /// Set once a client opens with the handshake used before revision 2026-07-28.
    legacy: bool,
    recent_calls: VecDeque<Instant>,
}

impl Server {
    /// Answers one line of input, or returns `None` for notifications.
    fn handle(&mut self, line: &[u8]) -> Option<Value> {
        let Ok(message) = serde_json::from_slice::<Value>(line) else {
            return Some(failure_reply(Value::Null, RpcError::new(PARSE_ERROR, "the message is not valid JSON")));
        };
        let id = message.get("id").cloned();
        let method = message.get("method").and_then(Value::as_str);
        let (Some(method), true) = (method, message["jsonrpc"] == "2.0") else {
            let id = id.filter(|id| id.is_string() || id.is_i64() || id.is_u64()).unwrap_or(Value::Null);
            return Some(failure_reply(id, RpcError::new(INVALID_REQUEST, "expected one JSON-RPC 2.0 request")));
        };
        let id = id?;
        if !(id.is_string() || id.is_i64() || id.is_u64()) {
            let error = RpcError::new(INVALID_REQUEST, "the request id must be a string or an integer");
            return Some(failure_reply(Value::Null, error));
        }
        let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
        Some(match self.dispatch(method, &params) {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(error) => failure_reply(id, error),
        })
    }

    fn dispatch(&mut self, method: &str, params: &Value) -> Result<Value, RpcError> {
        let server = json!({ "name": "usnpw", "version": env!("CARGO_PKG_VERSION") });
        if method == "initialize" {
            self.legacy = true;
            let requested = params["protocolVersion"].as_str();
            let version = LEGACY.into_iter().find(|&known| Some(known) == requested).unwrap_or(LEGACY[0]);
            return Ok(json!({
                "protocolVersion": version,
                "capabilities": { "tools": {} },
                "serverInfo": server,
                "instructions": INSTRUCTIONS
            }));
        }

        let meta = &params["_meta"];
        let modern = match meta.get("io.modelcontextprotocol/protocolVersion") {
            None if self.legacy => false,
            None => {
                return Err(RpcError::new(
                    INVALID_PARAMS,
                    "send io.modelcontextprotocol/protocolVersion in _meta, or open with initialize",
                ));
            }
            Some(version) if version == MODERN => {
                if !meta["io.modelcontextprotocol/clientCapabilities"].is_object() {
                    let message = "io.modelcontextprotocol/clientCapabilities is missing from _meta";
                    return Err(RpcError::new(INVALID_PARAMS, message));
                }
                true
            }
            Some(version) => {
                return Err(RpcError {
                    data: Some(json!({ "supported": [MODERN], "requested": version })),
                    ..RpcError::new(UNSUPPORTED_VERSION, "Unsupported protocol version")
                });
            }
        };

        let mut result = match method {
            "server/discover" if modern => json!({
                "supportedVersions": [MODERN],
                "capabilities": { "tools": {} },
                "instructions": INSTRUCTIONS
            }),
            "ping" if !modern => json!({}),
            "tools/list" => json!({ "tools": tools() }),
            "tools/call" => self.call(params)?,
            _ => return Err(RpcError::new(METHOD_NOT_FOUND, "this method is not supported")),
        };
        if modern {
            result["resultType"] = "complete".into();
            result["_meta"] = json!({ "io.modelcontextprotocol/serverInfo": server });
            if method != "tools/call" {
                result["ttlMs"] = 3_600_000.into();
                result["cacheScope"] = "public".into();
            }
        }
        Ok(result)
    }

    fn call(&mut self, params: &Value) -> Result<Value, RpcError> {
        let name = params["name"].as_str().ok_or_else(|| RpcError::new(INVALID_PARAMS, "the tool name is missing"))?;
        let arguments = match params.get("arguments") {
            None | Some(Value::Null) => Value::Object(Map::new()),
            Some(arguments) => arguments.clone(),
        };
        let outcome = match name {
            "generate_credentials" | "generate_passphrase" | "generate_password" | "generate_usernames" => {
                self.throttle().and_then(|()| self.run(name, arguments))
            }
            _ => return Err(RpcError::new(INVALID_PARAMS, "unknown tool")),
        };
        Ok(match outcome {
            Ok(structured) => json!({
                "content": [{ "type": "text", "text": structured.to_string() }],
                "structuredContent": structured,
                "isError": false
            }),
            Err(failure) => {
                let error = json!({ "error": { "code": failure.code, "message": failure.message } });
                json!({ "content": [{ "type": "text", "text": error.to_string() }], "isError": true })
            }
        })
    }

    fn throttle(&mut self) -> Result<(), Failure> {
        let now = Instant::now();
        while self.recent_calls.front().is_some_and(|&call| now.duration_since(call) >= CALL_WINDOW) {
            self.recent_calls.pop_front();
        }
        if self.recent_calls.len() >= MAX_CALLS {
            let message = format!("no more than {MAX_CALLS} calls a minute are allowed. Wait before trying again");
            return Err(Failure { code: "rate_limited", message, exit: 1 });
        }
        self.recent_calls.push_back(now);
        Ok(())
    }

    fn run(&self, tool: &str, arguments: Value) -> Result<Value, Failure> {
        match tool {
            "generate_usernames" => Ok(json!({ "usernames": usernames(&parse(arguments)?)? })),
            "generate_credentials" => {
                let input: CredentialsInput = parse(arguments)?;
                let names = usernames(&UsernameInput { platform: input.platform, ..Default::default() })?;
                let settings =
                    PasswordInput { length: input.length, symbols: input.symbols, every_class: input.every_class };
                let (secret, entropy_bits) = password(&settings)?;
                let delivered = self.delivery.deliver(Some(&names[0]), secret)?;
                Ok(json!({ "username": names[0], "entropy_bits": entropy_bits, "delivered": delivered }))
            }
            _ => {
                let (secret, entropy_bits) = if tool == "generate_passphrase" {
                    let input: PassphraseInput = parse(arguments)?;
                    at_most("words", input.words, MAX_WORDS)?;
                    secret(Format::Passphrase { words: input.words, delimiter: "-".to_owned() })?
                } else {
                    password(&parse(arguments)?)?
                };
                Ok(json!({ "entropy_bits": entropy_bits, "delivered": self.delivery.deliver(None, secret)? }))
            }
        }
    }
}

fn failure_reply(id: Value, error: RpcError) -> Value {
    let mut body = json!({ "code": error.code, "message": error.message });
    if let Some(data) = error.data {
        body["data"] = data;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": body })
}

/// Reads requests until the client closes its end, then clears the clipboard and returns.
pub fn serve(args: &McpArgs) -> Result<(), Failure> {
    let mut server = Server { delivery: Delivery::new(args)?, legacy: false, recent_calls: VecDeque::new() };
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.by_ref().take(MAX_LINE).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if line.len() as u64 == MAX_LINE && !line.ends_with(b"\n") {
            return Err(Failure::environment("message_too_large", "a client message was larger than 64 KiB"));
        }
        if line.trim_ascii().is_empty() {
            continue;
        }
        if let Some(reply) = server.handle(&line) {
            serde_json::to_writer(&mut output, &reply).map_err(io::Error::from)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}
