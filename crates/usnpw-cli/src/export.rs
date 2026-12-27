//! Encrypted export files: `--export` and `usnpw decrypt`.

use crate::args::{DecryptArgs, Export};
use crate::failure::Failure;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use usnpw_core::{DEFAULT_PASSPHRASE_WORDS, Format, PasswordRequest, Secret, generate_passwords};
use usnpw_export::{Error, SecretString, decrypt, encrypt, write_new};
use zeroize::Zeroizing;

/// Far larger than any export this program can write.
const MAX_FILE: u64 = 256 * 1024 * 1024;
const MAX_PASSPHRASE: u64 = 1024;

/// Writes what `render` produces to standard output, or to an encrypted file if one was asked for.
pub fn emit(export: &Export, render: impl Fn(&mut dyn Write) -> Result<(), Failure>) -> Result<(), Failure> {
    let Some(path) = &export.export else {
        let mut out = io::stdout().lock();
        render(&mut out)?;
        return Ok(out.flush()?);
    };
    // Checked again when writing. This saves choosing a passphrase for nothing.
    if path.symlink_metadata().is_ok() {
        return Err(failure(path, Error::AlreadyExists));
    }
    let (passphrase, generated) = new_passphrase(export.passphrase_stdin)?;

    // Measure first, so that the buffer never grows and leaves an unwiped copy behind.
    let mut size = Counter(0);
    render(&mut size)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(size.0));
    render(&mut *plaintext)?;

    let file = encrypt(&plaintext, &passphrase).map_err(|error| failure(path, error))?;
    write_new(path, &file).map_err(|error| failure(path, error))?;
    let mut notes = io::stderr().lock();
    writeln!(notes, "Encrypted to {}", path.display())?;
    if let Some(generated) = generated {
        writeln!(notes, "Passphrase: {}", generated.expose())?;
        writeln!(notes, "Save it now. Without it the file cannot be opened.")?;
    }
    Ok(())
}

pub fn decrypt_file(args: &DecryptArgs) -> Result<(), Failure> {
    let unreadable = |error| failure(&args.file, Error::Io(error));
    let mut contents = Vec::new();
    File::open(&args.file).and_then(|file| file.take(MAX_FILE).read_to_end(&mut contents)).map_err(unreadable)?;
    let passphrase = if args.passphrase_stdin { piped_passphrase()? } else { prompt("Passphrase: ")? };
    let plaintext = decrypt(&contents, passphrase).map_err(|error| failure(&args.file, error))?;
    let mut out = io::stdout().lock();
    out.write_all(&plaintext)?;
    Ok(out.flush()?)
}

/// The passphrase for a new file, and a copy to show if this program chose it.
fn new_passphrase(piped: bool) -> Result<(SecretString, Option<Secret>), Failure> {
    use usnpw_export::ExposeSecret;
    if piped {
        return Ok((piped_passphrase()?, None));
    }
    let first = prompt("Passphrase for the file (leave blank to generate one): ")?;
    if first.expose_secret().is_empty() {
        let format = Format::Passphrase { words: DEFAULT_PASSPHRASE_WORDS, delimiter: "-".to_owned() };
        let secret = generate_passwords(&PasswordRequest::new(format))?.secrets.swap_remove(0);
        return Ok((SecretString::from(secret.expose().to_owned()), Some(secret)));
    }
    if prompt("Repeat it: ")?.expose_secret() != first.expose_secret() {
        return Err(Failure::invalid("the passphrases do not match"));
    }
    Ok((first, None))
}

fn prompt(message: &str) -> Result<SecretString, Failure> {
    let answer = rpassword::prompt_password(message);
    answer.map(SecretString::from).map_err(|_| {
        Failure::invalid("there is no terminal to ask for the passphrase. Use --passphrase-stdin and pipe it in")
    })
}

/// The first line of standard input.
fn piped_passphrase() -> Result<SecretString, Failure> {
    let input = io::stdin();
    if input.is_terminal() {
        return Err(Failure::invalid("--passphrase-stdin expects the passphrase to be piped in"));
    }
    let mut text = Zeroizing::new(String::with_capacity(MAX_PASSPHRASE as usize + 32));
    input
        .lock()
        .take(MAX_PASSPHRASE)
        .read_to_string(&mut text)
        .map_err(|_| Failure::invalid("the passphrase is not text"))?;
    if text.len() as u64 == MAX_PASSPHRASE {
        return Err(Failure::invalid("the passphrase is too long"));
    }
    Ok(SecretString::from(text.lines().next().unwrap_or_default().to_owned()))
}

fn failure(path: &Path, error: Error) -> Failure {
    let message = match &error {
        Error::PassphraseTooShort => error.to_string(),
        _ => format!("{}: {error}", path.display()),
    };
    match error {
        Error::PassphraseTooShort | Error::AlreadyExists => Failure::invalid(message),
        Error::WrongPassphrase => Failure { code: "wrong_passphrase", message, exit: 2 },
        Error::Io(_) => Failure::environment("file_unavailable", message),
        _ => Failure::environment("unreadable_file", message),
    }
}

struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0 += buffer.len();
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
