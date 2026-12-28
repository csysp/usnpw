//! Export files encrypted with a passphrase, in the standard `age` format (<https://age-encryption.org/v1>).

pub use age::secrecy::{ExposeSecret, SecretString};

use age::{DecryptError, Decryptor, Encryptor, scrypt};
use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// Passphrases shorter than this are refused: an export can be attacked offline for as long as someone likes.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// Cost of testing one passphrase, as a power of two. 18 is the `age` tool's own default and needs 256 MiB.
/// It is fixed, not tuned to this computer, so that a file made on a fast one opens on a slow one.
const WORK_FACTOR: u8 = 18;
/// Files that demand more (1 GiB) are refused rather than exhausting memory.
const MAX_WORK_FACTOR: u8 = 20;

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    PassphraseTooShort,
    /// The passphrase is wrong, or the part of the file that depends on it was changed. The two look the same.
    WrongPassphrase,
    /// Not an `age` file, or one encrypted to a key and not a passphrase.
    NotAnExport,
    /// Changed or cut short after it was written.
    Damaged,
    TooCostly,
    AlreadyExists,
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PassphraseTooShort => write!(f, "the passphrase needs at least {MIN_PASSPHRASE_CHARS} characters"),
            Self::WrongPassphrase => f.write_str("the passphrase is wrong, or the file has been changed"),
            Self::NotAnExport => f.write_str("this is not a passphrase-encrypted age file"),
            Self::Damaged => f.write_str("the file is damaged or incomplete"),
            Self::TooCostly => f.write_str("opening this file would need more than 1 GiB of memory"),
            Self::AlreadyExists => f.write_str("a file with that name already exists"),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub fn encrypt(plaintext: &[u8], passphrase: &SecretString) -> Result<Vec<u8>, Error> {
    encrypt_with(plaintext, passphrase, WORK_FACTOR)
}

fn encrypt_with(plaintext: &[u8], passphrase: &SecretString, work_factor: u8) -> Result<Vec<u8>, Error> {
    if passphrase.expose_secret().chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(Error::PassphraseTooShort);
    }
    let mut recipient = scrypt::Recipient::new(passphrase.clone());
    recipient.set_work_factor(work_factor);
    let encryptor = Encryptor::with_recipients(std::iter::once(&recipient as _)).map_err(io::Error::other)?;
    let mut file = Vec::new();
    let mut writer = encryptor.wrap_output(&mut file)?;
    writer.write_all(plaintext)?;
    writer.finish()?;
    Ok(file)
}

/// Returns the contents only once the whole file has been verified.
pub fn decrypt(file: &[u8], passphrase: SecretString) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut identity = scrypt::Identity::new(passphrase);
    identity.set_max_work_factor(MAX_WORK_FACTOR);
    let mut reader = Decryptor::new_buffered(file)
        .and_then(|decryptor| decryptor.decrypt(std::iter::once(&identity as _)))
        .map_err(|error| match error {
            DecryptError::KeyDecryptionFailed | DecryptError::DecryptionFailed => Error::WrongPassphrase,
            DecryptError::ExcessiveWork { .. } => Error::TooCostly,
            DecryptError::InvalidMac | DecryptError::Io(_) => Error::Damaged,
            _ => Error::NotAnExport,
        })?;
    // Plaintext is always shorter than the file, so this buffer never moves and leaves no copy behind.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(file.len() + 32));
    // On failure the verified part is wiped here and never returned.
    reader.read_to_end(&mut plaintext).map_err(|_| Error::Damaged)?;
    Ok(plaintext)
}

/// Creates `path` with `contents`, all or nothing. Never replaces an existing file.
///
/// On Unix only the owner can read it. On Windows it takes the folder's permissions.
pub fn write_new(path: &Path, contents: &[u8]) -> Result<(), Error> {
    let folder = path.parent().filter(|folder| !folder.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut file = tempfile::Builder::new().prefix(".usnpw-").tempfile_in(folder)?;
    file.write_all(contents)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path).map_err(|failure| match failure.error.kind() {
        io::ErrorKind::AlreadyExists => Error::AlreadyExists,
        _ => Error::Io(failure.error),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &[u8] = b"username: tactile-moment\npassword: hunter2hunter2\n";

    fn passphrase(text: &str) -> SecretString {
        SecretString::from(text.to_owned())
    }

    fn sample() -> Vec<u8> {
        encrypt_with(TEXT, &passphrase("correct horse battery"), 4).unwrap()
    }

    #[test]
    fn round_trips_at_the_real_cost() {
        let file = encrypt(TEXT, &passphrase("correct horse battery")).unwrap();
        // The passphrase is the only way in, at the documented cost: no public key that could be broken instead.
        let text = String::from_utf8_lossy(&file);
        let (header, _) = text.split_once("\n---").unwrap();
        let recipients: Vec<_> = header.lines().filter(|line| line.starts_with("-> ")).collect();
        assert!(header.starts_with("age-encryption.org/v1\n"));
        assert_eq!(recipients.len(), 1, "{header}");
        assert!(recipients[0].starts_with("-> scrypt ") && recipients[0].ends_with(" 18"), "{header}");
        assert!(!file.windows(7).any(|part| part == b"hunter2"));
        assert_eq!(decrypt(&file, passphrase("correct horse battery")).unwrap().as_slice(), TEXT);
    }

    #[test]
    fn round_trips_across_chunks() {
        // age encrypts in 64 KiB chunks.
        for len in [0, 1, 65_535, 65_536, 65_537, 200_000] {
            let text = vec![7; len];
            let file = encrypt_with(&text, &passphrase("correct horse battery"), 4).unwrap();
            assert_eq!(decrypt(&file, passphrase("correct horse battery")).unwrap().as_slice(), text, "{len}");
        }
    }

    #[test]
    fn wrong_passphrase_is_refused() {
        assert!(matches!(decrypt(&sample(), passphrase("correct horse batterz")), Err(Error::WrongPassphrase)));
    }

    #[test]
    fn every_changed_byte_is_refused() {
        let file = sample();
        for i in 0..file.len() {
            let mut changed = file.clone();
            changed[i] ^= 1;
            assert!(decrypt(&changed, passphrase("correct horse battery")).is_err(), "byte {i}");
        }
    }

    #[test]
    fn every_truncation_and_extension_is_refused() {
        let file = sample();
        for len in 0..file.len() {
            assert!(decrypt(&file[..len], passphrase("correct horse battery")).is_err(), "length {len}");
        }
        assert!(decrypt(&[file.as_slice(), b"x"].concat(), passphrase("correct horse battery")).is_err());
    }

    #[test]
    fn a_file_cut_between_chunks_is_refused() {
        let file = encrypt_with(&vec![7; 200_000], &passphrase("correct horse battery"), 4).unwrap();
        let payload = file.len() - (200_000 + 4 * 16);
        assert!(decrypt(&file[..payload + 65_552], passphrase("correct horse battery")).is_err());
    }

    #[test]
    fn costly_files_and_short_passphrases_are_refused() {
        let costly = String::from_utf8_lossy(&sample()).replacen(" 4\n", " 21\n", 1);
        assert!(matches!(decrypt(costly.as_bytes(), passphrase("correct horse battery")), Err(Error::TooCostly)));
        assert!(matches!(encrypt(TEXT, &passphrase("elevenchars")), Err(Error::PassphraseTooShort)));
        assert!(matches!(decrypt(TEXT, passphrase("correct horse battery")), Err(Error::NotAnExport)));
    }

    #[test]
    fn writing_is_private_and_never_replaces() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("logins.age");
        write_new(&path, b"first").unwrap();
        assert!(matches!(write_new(&path, b"second"), Err(Error::AlreadyExists)));
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1, "a temporary file was left behind");
        assert!(matches!(write_new(&folder.path().join("missing/x.age"), b"x"), Err(Error::Io(_))));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}
