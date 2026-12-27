//! The `usnpw` command.

mod args;
mod export;
mod failure;
mod mcp;
mod output;

use args::{Cli, Command, Copy, Export, FormatName, PairArgs, PassphraseArgs, PasswordArgs, UsernameArgs};
use clap::{CommandFactory, Parser};
use export::emit;
use failure::Failure;
use output::{Document, Item, SCHEMA_VERSION, bits_text, print_failure, weak_warnings, write_json};
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;
use usnpw_clipboard::TimedClipboard;
use usnpw_core::{
    DEFAULT_SYMBOLS, Encoding, Format, Hash, LOOKALIKES, PasswordRequest, PasswordResult, UsernameRecord,
    UsernameRequest, WordCount, generate_passwords, generate_usernames,
};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    let cli = Cli::parse_from(args::expand(std::env::args_os().collect()));
    let json = match &cli.command {
        Some(Command::Password(args)) => args.output.json,
        Some(Command::Username(args)) => args.output.json,
        Some(Command::Passphrase(args)) => args.output.json,
        Some(Command::Pair(args)) => args.output.json,
        _ => false,
    };
    let result = match cli.command {
        None => {
            let username = UsernameRequest { count: 1, ..Default::default() };
            print_pair(&username, &PasswordRequest::default(), None, &Export::default(), false)
        }
        Some(Command::Password(args)) => password(&args),
        Some(Command::Username(args)) => username(&args),
        Some(Command::Passphrase(args)) => passphrase(&args),
        Some(Command::Pair(args)) => pair(&args),
        Some(Command::Completions { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "usnpw", &mut io::stdout());
            Ok(())
        }
        Some(Command::Decrypt(args)) => export::decrypt_file(&args),
        Some(Command::Mcp(args)) => mcp::serve(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            print_failure(&failure, json);
            ExitCode::from(failure.exit)
        }
    }
}

/// The password alphabet from the shared style flags.
fn password_format(length: usize, symbols: &str, every_class: bool, no_lookalikes: bool) -> Format {
    match Format::password(length, symbols) {
        Format::Characters { length, alphabet, .. } => {
            Format::Characters { length, alphabet: filter_lookalikes(alphabet, no_lookalikes), every_class }
        }
        other => other,
    }
}

fn filter_lookalikes(alphabet: String, enabled: bool) -> String {
    if enabled { alphabet.chars().filter(|&ch| !LOOKALIKES.contains(ch)).collect() } else { alphabet }
}

fn token_bytes(args: &PasswordArgs) -> Result<usize, Failure> {
    match (args.bytes, args.bits) {
        (0, 0) => Ok(32),
        (0, bits) if !bits.is_multiple_of(8) => Err(Failure::invalid("bits must be a multiple of 8")),
        (0, bits) => Ok(bits / 8),
        (bytes, _) => Ok(bytes),
    }
}

fn chosen_format(args: &PasswordArgs) -> Result<Format, Failure> {
    if args.bip39_wordlist.as_deref().is_some_and(|name| name != "bip39_en.txt") {
        return Err(Failure::invalid(
            "--bip39-wordlist is no longer supported: the official English list is built in. Remove the flag",
        ));
    }
    let token = |encoding| Ok(Format::Token { bytes: token_bytes(args)?, encoding });
    let hashed = |hash| {
        let encoding = Encoding::ALL.into_iter().find(|encoding| encoding.name() == args.out_enc);
        let encoding = encoding.ok_or_else(|| Failure::invalid("unknown --out-enc"))?;
        Ok(Format::HashedToken { bytes: token_bytes(args)?, hash, encoding })
    };
    if args.max_entropy {
        return Ok(Format::Token { bytes: 64, encoding: Encoding::Base64Url });
    }
    if args.format != FormatName::Password && (args.every_class || args.no_lookalikes) {
        return Err(Failure::invalid("--every-class and --no-lookalikes only apply to --format password"));
    }
    match args.format {
        FormatName::Password if args.charset.is_empty() => {
            let symbols = if args.no_symbols { "" } else { args.symbols.as_str() };
            Ok(password_format(args.length, symbols, args.every_class, args.no_lookalikes))
        }
        FormatName::Password => Ok(Format::Characters {
            length: args.length,
            alphabet: filter_lookalikes(args.charset.clone(), args.no_lookalikes),
            every_class: args.every_class,
        }),
        FormatName::Hex => token(Encoding::Hex),
        FormatName::Base64 => token(Encoding::Base64),
        FormatName::Base64url => token(Encoding::Base64Url),
        FormatName::Crock32 => token(Encoding::Crock32),
        FormatName::Crock32check => token(Encoding::Crock32Check),
        FormatName::Base58 => token(Encoding::Base58),
        FormatName::Base58check => token(Encoding::Base58Check),
        FormatName::Uuid => Ok(Format::Uuid),
        FormatName::Bip39 => {
            let words = match args.words.as_str() {
                "12" => WordCount::Twelve,
                "18" => WordCount::Eighteen,
                _ => WordCount::TwentyFour,
            };
            Ok(Format::Mnemonic { words, delimiter: args.delim.clone() })
        }
        FormatName::Sha256 => hashed(Hash::Sha256),
        FormatName::Sha512 => hashed(Hash::Sha512),
        FormatName::Sha3_256 => hashed(Hash::Sha3_256),
        FormatName::Sha3_512 => hashed(Hash::Sha3_512),
        FormatName::Blake2b => hashed(Hash::Blake2b),
        FormatName::Blake2s => hashed(Hash::Blake2s),
    }
}

fn password(args: &PasswordArgs) -> Result<(), Failure> {
    let mut pad = args.group_pad.chars();
    let group_pad = pad.next();
    if pad.next().is_some() {
        return Err(Failure::invalid("--group-pad must be a single character"));
    }
    let request = PasswordRequest {
        count: args.count,
        format: chosen_format(args)?,
        group_size: if args.max_entropy { 0 } else { args.group },
        group_separator: args.group_sep.clone(),
        group_pad,
    };
    secrets("password", &request, args.show_meta, &args.copy, &args.export, args.output.json)
}

fn passphrase(args: &PassphraseArgs) -> Result<(), Failure> {
    let format = Format::Passphrase { words: args.words, delimiter: args.delim.clone() };
    let request = PasswordRequest { count: args.count, ..PasswordRequest::new(format) };
    secrets("passphrase", &request, args.show_meta, &args.copy, &args.export, args.output.json)
}

fn print_warnings(warnings: &[String]) {
    for warning in warnings {
        let _ = writeln!(io::stderr(), "warning: {warning}");
    }
}

/// Copies the only secret in `result`, reports it through `report`, then waits until it is cleared.
fn copy_and_wait(
    result: &PasswordResult,
    copy: &Copy,
    report: impl FnOnce() -> Result<(), Failure>,
) -> Result<(), Failure> {
    let clear_after = Duration::from_secs(copy.clear_after);
    let clipboard = TimedClipboard::new(clear_after);
    clipboard.clear_on_signals()?;
    clipboard.copy(Zeroizing::new(result.secrets[0].expose().to_owned()))?;
    report()?;
    let _ = writeln!(
        io::stderr(),
        "Copied to the clipboard. It clears in {} seconds, or now if you press Ctrl+C.",
        copy.clear_after
    );
    std::thread::sleep(clear_after);
    Ok(())
}

fn secrets(
    kind: &'static str,
    request: &PasswordRequest,
    show_meta: bool,
    copy: &Copy,
    export: &Export,
    json: bool,
) -> Result<(), Failure> {
    if copy.copy && request.count != 1 {
        return Err(Failure::invalid("--copy works with one result at a time. Remove --count"));
    }
    let result = generate_passwords(request)?;
    let warnings = weak_warnings(&result);
    let render = |out: &mut dyn Write| {
        if json {
            let results = if copy.copy {
                vec![Item::default()]
            } else {
                let secrets = result.secrets.iter();
                secrets.map(|secret| Item { password: Some(secret.expose()), ..Default::default() }).collect()
            };
            return write_json(
                out,
                &Document {
                    schema_version: SCHEMA_VERSION,
                    kind,
                    results,
                    entropy_bits: Some(result.entropy_bits),
                    quality: Some(result.quality()),
                    copied: copy.copy,
                    warnings: warnings.clone(),
                },
            );
        }
        let meta = format!("[entropy={} bits quality={}]", bits_text(result.entropy_bits), result.quality());
        for secret in &result.secrets {
            match (copy.copy, show_meta) {
                (true, true) => writeln!(out, "{meta}")?,
                (true, false) => {}
                (false, true) => writeln!(out, "{}\t{meta}", secret.expose())?,
                (false, false) => writeln!(out, "{}", secret.expose())?,
            }
        }
        Ok(())
    };
    if !json {
        print_warnings(&warnings);
    }
    let report = || emit(export, render);
    if copy.copy { copy_and_wait(&result, copy, report) } else { report() }
}

fn username(args: &UsernameArgs) -> Result<(), Failure> {
    let result = generate_usernames(&UsernameRequest {
        block_reuse: !args.allow_token_reuse,
        max_scheme_share: args.max_scheme_pct,
        history: args.history,
        pool_scale: args.pool_scale,
        initials_weight: args.initials_weight,
        ..args.rules.request(args.count)
    })?;
    emit(&args.export, |out| {
        if args.output.json {
            return write_json(
                out,
                &Document {
                    schema_version: SCHEMA_VERSION,
                    kind: "username",
                    results: result.records.iter().map(username_item).collect(),
                    entropy_bits: None,
                    quality: None,
                    copied: false,
                    warnings: Vec::new(),
                },
            );
        }
        for record in &result.records {
            if args.show_meta {
                let (scheme, separator, case) = (record.scheme, record.separator, record.case_style);
                writeln!(out, "{}\t[{scheme}] sep='{separator}' case='{case}'", record.username)?;
            } else {
                writeln!(out, "{}", record.username)?;
            }
        }
        Ok(())
    })
}

fn username_item(record: &UsernameRecord) -> Item<'_> {
    Item {
        username: Some(&record.username),
        scheme: Some(record.scheme),
        separator: Some(record.separator),
        case_style: Some(record.case_style),
        ..Default::default()
    }
}

fn pair(args: &PairArgs) -> Result<(), Failure> {
    let symbols = if args.no_symbols { "" } else { DEFAULT_SYMBOLS };
    let format = password_format(args.length, symbols, args.every_class, args.no_lookalikes);
    let copy = args.copy.copy.then_some(&args.copy);
    print_pair(&args.rules.request(1), &PasswordRequest::new(format), copy, &args.export, args.output.json)
}

fn print_pair(
    username: &UsernameRequest,
    password: &PasswordRequest,
    copy: Option<&Copy>,
    export: &Export,
    json: bool,
) -> Result<(), Failure> {
    let usernames = generate_usernames(username)?;
    let passwords = generate_passwords(password)?;
    let username = usernames.records[0].username.as_str();
    let warnings = weak_warnings(&passwords);
    let render = |out: &mut dyn Write| {
        let password = copy.is_none().then(|| passwords.secrets[0].expose());
        if json {
            return write_json(
                out,
                &Document {
                    schema_version: SCHEMA_VERSION,
                    kind: "pair",
                    results: vec![Item { username: Some(username), password, ..Default::default() }],
                    entropy_bits: Some(passwords.entropy_bits),
                    quality: Some(passwords.quality()),
                    copied: copy.is_some(),
                    warnings: warnings.clone(),
                },
            );
        }
        writeln!(out, "username: {username}")?;
        if let Some(password) = password {
            writeln!(out, "password: {password}")?;
        }
        Ok(())
    };
    if !json {
        print_warnings(&warnings);
    }
    let report = || emit(export, render);
    match copy {
        Some(copy) => copy_and_wait(&passwords, copy, report),
        None => report(),
    }
}
