use clap::builder::PossibleValuesParser;
use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use std::ffi::OsString;
use std::path::PathBuf;
use usnpw_core::{DEFAULT_PASSPHRASE_WORDS, DEFAULT_SYMBOLS, PLATFORMS, UsernameRequest};

/// Private, offline password and username generator.
///
/// With no command, prints one username and one password. Flags without a command apply to `password`.
#[derive(Debug, Parser)]
#[command(name = "usnpw", version, infer_long_args = true, disable_help_subcommand = false)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Generate passwords, tokens, UUIDs or mnemonics
    #[command(visible_aliases = ["pass", "pw"])]
    Password(PasswordArgs),
    /// Generate usernames
    #[command(visible_aliases = ["user", "users", "uname"])]
    Username(UsernameArgs),
    /// Generate word-based passphrases
    Passphrase(PassphraseArgs),
    /// Generate a username and password for one platform
    Pair(PairArgs),
    /// Open an encrypted file and print its contents
    Decrypt(DecryptArgs),
    /// Print a shell completion script
    Completions { shell: Shell },
    /// Serve AI agents over standard input and output (Model Context Protocol)
    ///
    /// Agents receive usernames but never passwords. Passwords go to your clipboard, or to files in
    /// the folder you name here.
    Mcp(McpArgs),
}

#[derive(Args, Debug)]
pub struct Output {
    /// Print JSON (see docs/JSON_OUTPUT.md)
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct Copy {
    /// Copy the secret to the clipboard instead of printing it, then wait and clear it
    #[arg(short, long, conflicts_with = "export")]
    pub copy: bool,
    /// Seconds before a copied secret is cleared
    #[arg(long, value_name = "SECONDS", default_value_t = 45, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub clear_after: u64,
}

#[derive(Args, Debug, Default)]
pub struct Export {
    /// Write the results to a new passphrase-encrypted age file instead of printing them
    #[arg(long, value_name = "FILE")]
    pub export: Option<PathBuf>,
    /// Read the file's passphrase from standard input instead of asking
    #[arg(long, requires = "export")]
    pub passphrase_stdin: bool,
}

#[derive(Args, Debug)]
pub struct DecryptArgs {
    /// A file made with --export, or any age file encrypted with a passphrase
    pub file: PathBuf,
    /// Read the passphrase from standard input instead of asking
    #[arg(long)]
    pub passphrase_stdin: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum FormatName {
    Password,
    Hex,
    Base64,
    Base64url,
    Crock32,
    Crock32check,
    Base58,
    Base58check,
    Uuid,
    Bip39,
    Sha256,
    Sha512,
    #[value(name = "sha3_256")]
    Sha3_256,
    #[value(name = "sha3_512")]
    Sha3_512,
    Blake2b,
    Blake2s,
}

#[derive(Args, Debug)]
#[command(infer_long_args = true)]
pub struct PasswordArgs {
    /// Password length
    #[arg(short, long, default_value_t = 20)]
    pub length: usize,
    /// How many to generate
    #[arg(short = 'n', long, default_value_t = 1)]
    pub count: usize,
    /// Exact character set to use, replacing letters, digits and symbols
    #[arg(long, default_value = "", hide_default_value = true, allow_hyphen_values = true)]
    pub charset: String,
    /// Symbols to include
    #[arg(long, default_value = DEFAULT_SYMBOLS, allow_hyphen_values = true)]
    pub symbols: String,
    /// Use letters and digits only
    #[arg(long)]
    pub no_symbols: bool,
    /// Require at least one lowercase letter, uppercase letter, digit and symbol
    #[arg(long)]
    pub every_class: bool,
    /// Leave out characters that are easy to confuse: 0 O o 1 l I |
    #[arg(long)]
    pub no_lookalikes: bool,
    /// Preset: 512 random bits as base64url
    #[arg(long)]
    pub max_entropy: bool,
    /// Output format
    #[arg(long, value_enum, default_value = "password")]
    pub format: FormatName,
    /// Random bytes for token and hash formats (0: use --bits, or 32)
    #[arg(long, default_value_t = 0)]
    pub bytes: usize,
    /// Random bits for token and hash formats, when --bytes is 0
    #[arg(long, default_value_t = 0)]
    pub bits: usize,
    /// Encoding for hash formats
    #[arg(long, default_value = "hex", value_parser = PossibleValuesParser::new(usnpw_core::Encoding::ALL.map(|e| e.name())))]
    pub out_enc: String,
    /// Split output into groups of this many characters
    #[arg(long, default_value_t = 0)]
    pub group: usize,
    /// Separator between groups
    #[arg(long, default_value = "-", allow_hyphen_values = true)]
    pub group_sep: String,
    /// Character that fills the last group
    #[arg(long, default_value = "", hide_default_value = true, allow_hyphen_values = true)]
    pub group_pad: String,
    /// Words in a bip39 mnemonic
    #[arg(long, default_value = "24", value_parser = ["12", "18", "24"])]
    pub words: String,
    /// Separator between bip39 words
    #[arg(long, default_value = " ", allow_hyphen_values = true)]
    pub delim: String,
    /// Kept for older scripts. Only the built-in English list is supported.
    #[arg(long, hide = true)]
    pub bip39_wordlist: Option<String>,
    /// Print the strength of the settings beside each result
    #[arg(long, visible_alias = "meta")]
    pub show_meta: bool,
    #[command(flatten)]
    pub copy: Copy,
    #[command(flatten)]
    pub export: Export,
    #[command(flatten)]
    pub output: Output,
}

#[derive(Args, Debug)]
#[command(infer_long_args = true)]
pub struct UsernameArgs {
    /// How many to generate
    #[arg(short = 'n', long, default_value_t = 10)]
    pub count: usize,
    #[command(flatten)]
    pub rules: UsernameRules,
    /// Highest share of a batch any one naming pattern may take
    #[arg(long, default_value_t = 0.28)]
    pub max_scheme_pct: f64,
    /// How many recent usernames to vary against
    #[arg(long, default_value_t = 10)]
    pub history: usize,
    /// Vocabulary available to one batch, 1 to 6
    #[arg(long, default_value_t = 4)]
    pub pool_scale: usize,
    /// Weight of the initials pattern (0: off)
    #[arg(long, default_value_t = 0.0)]
    pub initials_weight: f64,
    /// Let usernames in a batch share words, for larger batches
    #[arg(long)]
    pub allow_token_reuse: bool,
    /// Print the pattern, separator and case style beside each username
    #[arg(long)]
    pub show_meta: bool,
    #[command(flatten)]
    pub export: Export,
    #[command(flatten)]
    pub output: Output,
}

#[derive(Args, Debug)]
pub struct UsernameRules {
    /// Platform whose username rules apply
    #[arg(long, default_value = "generic", value_parser = PossibleValuesParser::new(PLATFORMS.map(|p| p.name)))]
    pub profile: String,
    /// Shortest username
    #[arg(long, default_value_t = 8)]
    pub min_len: usize,
    /// Longest username
    #[arg(long, default_value_t = 16)]
    pub max_len: usize,
    /// Reject usernames that start with this (repeatable)
    #[arg(long, value_name = "TEXT")]
    pub disallow_prefix: Vec<String>,
    /// Reject usernames that contain this (repeatable)
    #[arg(long, value_name = "TEXT")]
    pub disallow_substring: Vec<String>,
    /// Reject usernames that start with a digit (the default)
    #[arg(long, overrides_with = "allow_leading_digit")]
    pub no_leading_digit: bool,
    /// Accept usernames that start with a digit
    #[arg(long, overrides_with = "no_leading_digit")]
    pub allow_leading_digit: bool,
}

impl UsernameRules {
    pub fn request(&self, count: usize) -> UsernameRequest {
        let default = UsernameRequest::default();
        UsernameRequest {
            count,
            min_len: self.min_len,
            max_len: self.max_len,
            platform: usnpw_core::Platform::by_name(&self.profile).unwrap_or(default.platform),
            disallow_prefixes: self.disallow_prefix.clone(),
            disallow_substrings: self.disallow_substring.clone(),
            no_leading_digit: !self.allow_leading_digit,
            ..default
        }
    }
}

#[derive(Args, Debug)]
#[command(infer_long_args = true)]
pub struct PassphraseArgs {
    /// Words per passphrase, 11 bits each
    #[arg(short, long, default_value_t = DEFAULT_PASSPHRASE_WORDS)]
    pub words: usize,
    /// How many to generate
    #[arg(short = 'n', long, default_value_t = 1)]
    pub count: usize,
    /// Separator between words
    #[arg(long, default_value = "-", allow_hyphen_values = true)]
    pub delim: String,
    /// Print the strength of the settings beside each result
    #[arg(long, visible_alias = "meta")]
    pub show_meta: bool,
    #[command(flatten)]
    pub copy: Copy,
    #[command(flatten)]
    pub export: Export,
    #[command(flatten)]
    pub output: Output,
}

#[derive(Args, Debug)]
#[command(infer_long_args = true)]
pub struct PairArgs {
    #[command(flatten)]
    pub rules: UsernameRules,
    /// Password length
    #[arg(short, long, default_value_t = 20)]
    pub length: usize,
    /// Use letters and digits only
    #[arg(long)]
    pub no_symbols: bool,
    /// Require at least one lowercase letter, uppercase letter, digit and symbol
    #[arg(long)]
    pub every_class: bool,
    /// Leave out characters that are easy to confuse: 0 O o 1 l I |
    #[arg(long)]
    pub no_lookalikes: bool,
    #[command(flatten)]
    pub copy: Copy,
    #[command(flatten)]
    pub export: Export,
    #[command(flatten)]
    pub output: Output,
}

#[derive(Args, Debug)]
pub struct McpArgs {
    /// Write each secret to a new private file in this folder instead of the clipboard
    #[arg(long, value_name = "FOLDER")]
    pub secret_dir: Option<PathBuf>,
    /// Seconds before a copied secret is cleared
    #[arg(long, value_name = "SECONDS", default_value_t = 45, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub clear_after: u64,
}

/// Applies the shortcuts the Python tool offered: a leading flag means `password`, and commands ignore case.
pub fn expand(mut args: Vec<OsString>) -> Vec<OsString> {
    if let Some(first) = args.get(1).and_then(|arg| arg.to_str()).map(str::to_owned) {
        if !first.starts_with('-') {
            args[1] = first.to_lowercase().into();
        } else if !["-h", "--help", "-V", "--version"].contains(&first.as_str()) {
            args.insert(1, "password".into());
        }
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn shortcuts_expand() {
        let expand = |line: &str| {
            let args = line.split(' ').map(OsString::from).collect();
            super::expand(args).into_iter().map(|arg| arg.into_string().unwrap()).collect::<Vec<_>>().join(" ")
        };
        assert_eq!(expand("usnpw"), "usnpw");
        assert_eq!(expand("usnpw -n 5"), "usnpw password -n 5");
        assert_eq!(expand("usnpw PW -n 5"), "usnpw pw -n 5");
        assert_eq!(expand("usnpw --help"), "usnpw --help");
        assert_eq!(expand("usnpw --version"), "usnpw --version");
    }
}
