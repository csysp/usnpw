use crate::failure::Failure;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use usnpw_core::Secret;

enum Message {
    Copy(Secret, Sender<Result<(), Failure>>),
    Stop,
}

/// Holds copied secrets and clears each one after a delay, when replaced, or when the program ends.
///
/// One thread owns the clipboard: on Linux its contents exist only while the owner is running.
pub struct TimedClipboard {
    sender: Sender<Message>,
    thread: Option<JoinHandle<()>>,
}

impl TimedClipboard {
    /// Also takes over Ctrl+C and termination signals, so that they clear the clipboard first.
    pub fn start(clear_after: Duration) -> Result<Self, Failure> {
        let (sender, receiver) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let mut held: Option<(arboard::Clipboard, Secret, Instant)> = None;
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
                        let result = copy(&secret);
                        let outcome = result.map(|clipboard| {
                            held = Some((clipboard, secret, Instant::now() + clear_after));
                        });
                        // A caller that has gone away no longer needs the answer.
                        let _ = reply.send(outcome);
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Ok(Message::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        });
        let on_signal = sender.clone();
        ctrlc::set_handler(move || {
            // The main thread may be blocked reading input, so end the program from here.
            let _ = on_signal.send(Message::Stop);
            std::thread::sleep(Duration::from_millis(300));
            std::process::exit(130);
        })
        .map_err(|error| Failure::environment("clipboard_unavailable", error.to_string()))?;
        Ok(Self { sender, thread: Some(thread) })
    }

    pub fn copy(&self, secret: Secret) -> Result<(), Failure> {
        let gone = || Failure::environment("clipboard_unavailable", "the clipboard stopped responding");
        let (reply, answer) = mpsc::channel();
        self.sender.send(Message::Copy(secret, reply)).map_err(|_| gone())?;
        answer.recv().map_err(|_| gone())?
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

fn copy(secret: &Secret) -> Result<arboard::Clipboard, Failure> {
    let attempt = || {
        let mut clipboard = arboard::Clipboard::new()?;
        private(clipboard.set()).text(secret.expose())?;
        Ok(clipboard)
    };
    attempt().map_err(|error: arboard::Error| {
        Failure::environment("clipboard_unavailable", format!("could not use the clipboard: {error}"))
    })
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
fn clear(mut clipboard: arboard::Clipboard, secret: &Secret) {
    if clipboard.get_text().is_ok_and(|text| text == secret.expose()) {
        let _ = clipboard.clear();
    }
}
