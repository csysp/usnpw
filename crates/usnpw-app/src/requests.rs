//! Turns the form into requests, and results into rows and export text.

use crate::ui::{App, Form};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use usnpw_core::{
    DEFAULT_PASSPHRASE_WORDS, DEFAULT_SYMBOLS, Encoding, Error, Format, Hash, LOOKALIKES, PLATFORMS, PasswordRequest,
    UsernameRequest, WEAK_ENTROPY_BITS, WordCount, generate_passwords, generate_usernames,
};
use zeroize::Zeroizing;

/// One result. The text is wiped when dropped.
pub struct Entry {
    pub label: &'static str,
    pub text: Zeroizing<String>,
    pub secret: bool,
}

impl Entry {
    pub fn secret(label: &'static str, text: &str) -> Self {
        Self { label, text: Zeroizing::new(text.to_owned()), secret: true }
    }

    fn username(text: &str) -> Self {
        Self { label: "Username", text: Zeroizing::new(text.to_owned()), secret: false }
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Characters,
    Token(Encoding),
    Hashed(Hash),
    Uuid,
    Mnemonic,
}

const FORMATS: [(&str, Kind); 16] = [
    ("Password", Kind::Characters),
    ("Hex", Kind::Token(Encoding::Hex)),
    ("Base64", Kind::Token(Encoding::Base64)),
    ("Base64 (URL-safe)", Kind::Token(Encoding::Base64Url)),
    ("Crockford Base32", Kind::Token(Encoding::Crock32)),
    ("Crockford Base32 + check", Kind::Token(Encoding::Crock32Check)),
    ("Base58", Kind::Token(Encoding::Base58)),
    ("Base58 + check", Kind::Token(Encoding::Base58Check)),
    ("UUID", Kind::Uuid),
    ("Recovery phrase (BIP39)", Kind::Mnemonic),
    ("SHA-256 token", Kind::Hashed(Hash::Sha256)),
    ("SHA-512 token", Kind::Hashed(Hash::Sha512)),
    ("SHA3-256 token", Kind::Hashed(Hash::Sha3_256)),
    ("SHA3-512 token", Kind::Hashed(Hash::Sha3_512)),
    ("BLAKE2b token", Kind::Hashed(Hash::Blake2b)),
    ("BLAKE2s token", Kind::Hashed(Hash::Blake2s)),
];

fn site_name(name: &'static str) -> &'static str {
    if name == "generic" { "Any site" } else { name }
}

pub fn fill_choices(app: &App) {
    let form = app.global::<Form>();
    let strings = |names: Vec<&str>| {
        ModelRc::new(VecModel::from(names.into_iter().map(SharedString::from).collect::<Vec<SharedString>>()))
    };
    form.set_platforms(strings(PLATFORMS.iter().map(|platform| site_name(platform.name)).collect()));
    form.set_formats(strings(FORMATS.iter().map(|(name, _)| *name).collect()));
    form.set_encodings(strings(Encoding::ALL.iter().map(|encoding| encoding.name()).collect()));
    let kinds = FORMATS.iter().map(|(_, kind)| match kind {
        Kind::Characters => 0,
        Kind::Token(_) => 1,
        Kind::Hashed(_) => 2,
        Kind::Uuid => 3,
        Kind::Mnemonic => 4,
    });
    form.set_format_kinds(ModelRc::new(VecModel::from(kinds.collect::<Vec<i32>>())));
}

/// Puts every field back to its default. The current tab stays.
pub fn reset(app: &App) {
    let form = app.global::<Form>();
    form.set_login_platform(0);
    form.set_login_length(20);
    form.set_login_symbols(true);
    form.set_login_every_class(false);
    form.set_login_no_lookalikes(false);

    form.set_format(0);
    form.set_password_count(1);
    form.set_password_length(20);
    form.set_symbols(DEFAULT_SYMBOLS.into());
    form.set_charset("".into());
    form.set_every_class(false);
    form.set_no_lookalikes(false);
    form.set_token_bytes(32);
    form.set_hash_encoding(0);
    form.set_mnemonic_words(2);
    form.set_mnemonic_separator(" ".into());
    form.set_group_size(0);
    form.set_group_separator("-".into());
    form.set_group_pad("".into());

    form.set_passphrase_count(1);
    form.set_passphrase_words(DEFAULT_PASSPHRASE_WORDS as i32);
    form.set_passphrase_separator("-".into());

    form.set_username_platform(0);
    form.set_username_count(10);
    form.set_min_length(8);
    form.set_max_length(16);
    form.set_not_starting("".into());
    form.set_not_containing("".into());
    form.set_leading_digit(false);
    form.set_reuse_words(false);
    form.set_history(10);
    form.set_vocabulary(4);
    form.set_pattern_share(28);
    form.set_initials_weight(0);

    form.set_open_path("".into());
    form.set_open_passphrase("".into());
    form.set_saving(false);
    form.set_save_path("".into());
    form.set_save_passphrase("".into());
    form.set_save_repeat("".into());
}

fn size(value: i32) -> usize {
    usize::try_from(value).unwrap_or(0)
}

fn list(text: &str) -> Vec<String> {
    text.split(',').map(str::trim).filter(|part| !part.is_empty()).map(str::to_owned).collect()
}

fn characters(length: i32, alphabet: String, every_class: bool, no_lookalikes: bool) -> Format {
    let alphabet = alphabet.chars().filter(|&ch| !no_lookalikes || !LOOKALIKES.contains(ch)).collect();
    Format::Characters { length: size(length), alphabet, every_class }
}

fn letters_and(symbols: &str) -> String {
    ('a'..='z').chain('A'..='Z').chain('0'..='9').chain(symbols.chars()).collect()
}

fn password_request(form: &Form) -> PasswordRequest {
    let (_, kind) = FORMATS[size(form.get_format()).min(FORMATS.len() - 1)];
    let bytes = size(form.get_token_bytes());
    let format = match kind {
        Kind::Characters => {
            let charset = form.get_charset();
            let alphabet = if charset.is_empty() { letters_and(&form.get_symbols()) } else { charset.to_string() };
            characters(form.get_password_length(), alphabet, form.get_every_class(), form.get_no_lookalikes())
        }
        Kind::Token(encoding) => Format::Token { bytes, encoding },
        Kind::Hashed(hash) => {
            let encoding = Encoding::ALL[size(form.get_hash_encoding()).min(Encoding::ALL.len() - 1)];
            Format::HashedToken { bytes, hash, encoding }
        }
        Kind::Uuid => Format::Uuid,
        Kind::Mnemonic => {
            let words = [WordCount::Twelve, WordCount::Eighteen, WordCount::TwentyFour];
            let words = words[size(form.get_mnemonic_words()).min(2)];
            Format::Mnemonic { words, delimiter: form.get_mnemonic_separator().to_string() }
        }
    };
    PasswordRequest {
        count: size(form.get_password_count()),
        format,
        group_size: size(form.get_group_size()),
        group_separator: form.get_group_separator().to_string(),
        group_pad: form.get_group_pad().chars().next(),
    }
}

fn username_request(form: &Form) -> UsernameRequest {
    UsernameRequest {
        count: size(form.get_username_count()),
        min_len: size(form.get_min_length()),
        max_len: size(form.get_max_length()),
        platform: &PLATFORMS[size(form.get_username_platform()).min(PLATFORMS.len() - 1)],
        block_reuse: !form.get_reuse_words(),
        disallow_prefixes: list(&form.get_not_starting()),
        disallow_substrings: list(&form.get_not_containing()),
        no_leading_digit: !form.get_leading_digit(),
        max_scheme_share: f64::from(form.get_pattern_share()) / 100.0,
        history: size(form.get_history()),
        pool_scale: size(form.get_vocabulary()),
        initials_weight: f64::from(form.get_initials_weight()),
    }
}

/// `1 result`, `2 results`.
pub fn count(number: usize, noun: &str) -> String {
    format!("{number} {noun}{}", if number == 1 { "" } else { "s" })
}

/// Generates for the current tab. Returns the results and a message about them.
pub fn generate(app: &App) -> Result<(Vec<Entry>, String), Error> {
    let form = app.global::<Form>();
    let mut entries = Vec::new();
    let (label, request) = match form.get_tab() {
        0 => {
            let platform = &PLATFORMS[size(form.get_login_platform()).min(PLATFORMS.len() - 1)];
            let usernames = generate_usernames(&UsernameRequest { count: 1, platform, ..Default::default() })?;
            entries.push(Entry::username(&usernames.records[0].username));
            let alphabet = letters_and(if form.get_login_symbols() { DEFAULT_SYMBOLS } else { "" });
            let (every_class, no_lookalikes) = (form.get_login_every_class(), form.get_login_no_lookalikes());
            (
                "Password",
                PasswordRequest::new(characters(form.get_login_length(), alphabet, every_class, no_lookalikes)),
            )
        }
        1 => ("Password", password_request(&form)),
        2 => {
            let delimiter = form.get_passphrase_separator().to_string();
            let format = Format::Passphrase { words: size(form.get_passphrase_words()), delimiter };
            ("Passphrase", PasswordRequest { count: size(form.get_passphrase_count()), ..PasswordRequest::new(format) })
        }
        _ => {
            let result = generate_usernames(&username_request(&form))?;
            entries.extend(result.records.iter().map(|record| Entry::username(&record.username)));
            let note = format!("{} generated.", count(entries.len(), "username"));
            return Ok((entries, note));
        }
    };
    let result = generate_passwords(&request)?;
    entries.extend(result.secrets.iter().map(|secret| Entry::secret(label, secret.expose())));
    let strength = format!("Strength: {:.0} bits ({}).", result.entropy_bits, result.quality());
    let note = if result.is_weak() {
        format!("{strength} This is weak: aim for at least {WEAK_ENTROPY_BITS} bits.")
    } else {
        strength
    };
    Ok((entries, note))
}

pub const FILE_PASSPHRASE: &str = "File passphrase";
const USERNAME: &str = "username: ";
const PASSWORD: &str = "password: ";

/// The same text the command line writes: labelled lines for a login, bare lines for a list.
pub fn export_text(entries: &[Entry]) -> Zeroizing<String> {
    // The passphrase of an earlier export must not end up inside a new one.
    let entries = || entries.iter().filter(|entry| entry.label != FILE_PASSPHRASE);
    let labelled = entries().any(|entry| entry.secret) && entries().any(|entry| !entry.secret);
    let size = entries().map(|entry| entry.text.len() + PASSWORD.len() + 1).sum();
    let mut text = Zeroizing::new(String::with_capacity(size));
    for entry in entries() {
        if labelled {
            text.push_str(if entry.secret { PASSWORD } else { USERNAME });
        }
        text.push_str(&entry.text);
        text.push('\n');
    }
    text
}

/// Splits an opened file into rows. Anything not marked as a username is treated as secret.
pub fn read_export(text: &str) -> Vec<Entry> {
    let entry = |line: &str| match (line.strip_prefix(USERNAME), line.strip_prefix(PASSWORD)) {
        (Some(username), _) => Entry::username(username),
        (_, Some(password)) => Entry::secret("Password", password),
        _ => Entry::secret("Entry", line),
    };
    text.lines().filter(|line| !line.is_empty()).map(entry).collect()
}
