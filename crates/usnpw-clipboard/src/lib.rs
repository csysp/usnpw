//! Clipboard copies that clear themselves.
//!
//! [`TimedClipboard`] holds the clipboard inside this process. [`ClipboardHelper`] does it from a second process,
//! which clears the clipboard even if this one is killed.

mod helper;

pub use helper::{ClipboardHelper, run_helper};

use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Why the clipboard could not be used, in words for the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    fn gone() -> Self {
        Self("the clipboard stopped responding".to_owned())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

enum Message {
    Copy(Zeroizing<String>, Sender<Result<(), Error>>),
    Clear(Sender<()>),
    Stop,
}

/// Holds copied secrets and clears each one after a delay, when replaced, or when dropped.
///
/// One thread owns the clipboard: on Linux its contents exist only while the owner is running.
pub struct TimedClipboard {
    sender: Sender<Message>,
    thread: Option<JoinHandle<()>>,
}

impl TimedClipboard {
    pub fn new(clear_after: Duration) -> Self {
        let (sender, receiver) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let mut held: Option<(arboard::Clipboard, Zeroizing<String>, Instant)> = None;
            loop {
                let message = match &held {
                    Some((.., deadline)) => receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())),
                    None => receiver.recv().map_err(|_| RecvTimeoutError::Disconnected),
                };
                if let Some((clipboard, secret, _)) = held.take() {
                    clear(clipboard, &secret);
                }
                match message {
                    Ok(Message::Copy(secret, reply)) => {
                        let outcome = copy(&secret).map(|clipboard| {
                            held = Some((clipboard, secret, Instant::now() + clear_after));
                        });
                        // A caller that has gone away no longer needs the answer.
                        let _ = reply.send(outcome);
                    }
                    Ok(Message::Clear(reply)) => {
                        let _ = reply.send(());
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Ok(Message::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        });
        Self { sender, thread: Some(thread) }
    }

    /// Takes over Ctrl+C and termination signals for the whole process, so that they clear the clipboard first.
    pub fn clear_on_signals(&self) -> Result<(), Error> {
        let sender = self.sender.clone();
        ctrlc::set_handler(move || {
            // The main thread may be blocked reading input, so end the program from here.
            let (reply, done) = mpsc::channel();
            let _ = sender.send(Message::Clear(reply));
            let _ = done.recv_timeout(Duration::from_secs(1));
            std::process::exit(130);
        })
        .map_err(|error| Error(error.to_string()))
    }

    pub fn copy(&self, secret: Zeroizing<String>) -> Result<(), Error> {
        let (reply, answer) = mpsc::channel();
        self.sender.send(Message::Copy(secret, reply)).map_err(|_| Error::gone())?;
        answer.recv().map_err(|_| Error::gone())?
    }

    /// Clears a copied secret now, unless something else has been copied since.
    pub fn clear(&self) -> Result<(), Error> {
        let (reply, done) = mpsc::channel();
        self.sender.send(Message::Clear(reply)).map_err(|_| Error::gone())?;
        done.recv().map_err(|_| Error::gone())
    }
}

impl Drop for TimedClipboard {
    fn drop(&mut self) {
        let _ = self.sender.send(Message::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn copy(secret: &str) -> Result<arboard::Clipboard, Error> {
    let attempt = || {
        let mut clipboard = arboard::Clipboard::new()?;
        private(clipboard.set()).text(secret)?;
        Ok(clipboard)
    };
    attempt().map_err(|error: arboard::Error| Error(format!("could not use the clipboard: {error}")))
}

/// Asks clipboard history, cloud sync and clipboard managers to skip this entry.
#[cfg(windows)]
fn private(set: arboard::Set<'_>) -> arboard::Set<'_> {
    use arboard::SetExtWindows;
    set.exclude_from_monitoring().exclude_from_cloud().exclude_from_history()
}

#[cfg(target_os = "macos")]
fn private(set: arboard::Set<'_>) -> arboard::Set<'_> {
    use arboard::SetExtApple;
    set.exclude_from_history()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn private(set: arboard::Set<'_>) -> arboard::Set<'_> {
    use arboard::SetExtLinux;
    set.exclude_from_history()
}

/// Clears the clipboard unless something else has been copied since.
fn clear(mut clipboard: arboard::Clipboard, secret: &str) {
    if clipboard.get_text().is_ok_and(|text| text == secret) {
        let _ = clipboard.clear();
    }
}
