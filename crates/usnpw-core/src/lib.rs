//! Offline generation of passwords, secrets and usernames.
//!
//! This crate does no I/O beyond reading the operating system's random source: no network, no files,
//! no printing. The command line and the desktop app are both thin layers over it.

mod bip39;
mod encode;
mod error;
mod password;
mod platform;
mod pools;
mod random;
mod schemes;
mod secret;
mod username;

pub use bip39::{mnemonic_from_entropy, wordlist as bip39_wordlist};
pub use encode::{Encoding, group};
pub use error::{Error, ErrorKind};
pub use password::{
    DEFAULT_PASSPHRASE_WORDS, DEFAULT_SYMBOLS, EXPORT_PASSPHRASE_WORDS, Format, Hash, LOOKALIKES, MAX_COUNT,
    MAX_ENTROPY_BYTES, MAX_LENGTH, MAX_PASSPHRASE_WORDS, PasswordRequest, PasswordResult, WEAK_ENTROPY_BITS, WordCount,
    generate_passwords, generate_passwords_with, hash,
};
pub use platform::{PLATFORMS, Platform};
pub use random::{OsRandom, Random, RandomSource};
pub use secret::Secret;
pub use username::{
    MAX_USERNAME_COUNT, UsernameRecord, UsernameRequest, UsernameResult, generate_usernames, generate_usernames_with,
};
