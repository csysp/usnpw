use crate::{Error, TimedClipboard};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// Larger than any one result.
const MAX_SECRET: usize = 1024 * 1024;

/// A clipboard held by a second process.
///
/// The operating system closes the pipe between them when this process ends for any reason, and the helper then
/// clears the clipboard. Cleanup inside this process would not run if it were killed, or on Quit in macOS.
pub struct ClipboardHelper {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl ClipboardHelper {
    /// Starts `command`, which must call [`run_helper`].
    pub fn start(mut command: Command) -> Result<Self, Error> {
        let failed = |error: io::Error| Error(format!("could not start the clipboard helper: {error}"));
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().map_err(failed)?;
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else { return Err(Error::gone()) };
        Ok(Self { child, input: Some(input), output: BufReader::new(output) })
    }

    pub fn copy(&mut self, secret: &str) -> Result<(), Error> {
        self.request(secret.as_bytes())
    }

    /// Clears a copied secret now, unless something else has been copied since.
    pub fn clear(&mut self) -> Result<(), Error> {
        self.request(&[])
    }

    /// Sends a length and that many bytes, and reads one line back: empty for success, or what went wrong.
    fn request(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let mut exchange = || {
            let input = self.input.as_mut()?;
            input.write_all(&u32::try_from(bytes.len()).ok()?.to_le_bytes()).ok()?;
            input.write_all(bytes).ok()?;
            input.flush().ok()?;
            let mut answer = String::new();
            self.output.read_line(&mut answer).ok()?;
            answer.strip_suffix('\n').map(str::to_owned)
        };
        match exchange() {
            Some(answer) if answer.is_empty() => Ok(()),
            Some(answer) => Err(Error(answer)),
            None => Err(Error::gone()),
        }
    }
}

impl Drop for ClipboardHelper {
    fn drop(&mut self) {
        // Closing the pipe is the signal to clear and exit.
        self.input = None;
        let _ = self.child.wait();
    }
}

/// The helper's side: serves requests from standard input until it closes, then clears the clipboard.
pub fn run_helper(clear_after: Duration) -> io::Result<()> {
    let clipboard = TimedClipboard::new(clear_after);
    clipboard.clear_on_signals().map_err(io::Error::other)?;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut length = [0; 4];
        if input.read_exact(&mut length).is_err() {
            return Ok(());
        }
        let length = u32::from_le_bytes(length) as usize;
        if length > MAX_SECRET {
            return Err(io::Error::other("the text is too long"));
        }
        let answer = if length == 0 {
            clipboard.clear()
        } else {
            let mut bytes = vec![0; length];
            input.read_exact(&mut bytes)?;
            match String::from_utf8(bytes) {
                Ok(text) => clipboard.copy(Zeroizing::new(text)),
                Err(error) => {
                    error.into_bytes().zeroize();
                    Err(Error("the text is not valid".to_owned()))
                }
            }
        };
        let answer = answer.err().map(|error| error.to_string().replace('\n', " ")).unwrap_or_default();
        writeln!(output, "{answer}")?;
        output.flush()?;
    }
}
