//! The USnPw desktop app.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod requests;

use requests::Entry;
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, VecModel};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;
use usnpw_clipboard::{ClipboardHelper, run_helper};
use usnpw_core::{DEFAULT_PASSPHRASE_WORDS, Format, PasswordRequest, generate_passwords};
use usnpw_export::{ExposeSecret, SecretString, decrypt, encrypt, write_new};

// The generated code is not ours to lint.
#[allow(clippy::all, clippy::unwrap_used, clippy::panic)]
mod ui {
    slint::include_modules!();
}
use ui::{App, Form, Row};

const CLEAR_AFTER: Duration = Duration::from_secs(45);
/// Starts this program as the process that holds the clipboard.
const HELPER_FLAG: &str = "--clipboard-helper";
const HIDDEN: &str = "••••••••••••";
/// Far larger than any file this program can write.
const MAX_FILE: u64 = 256 * 1024 * 1024;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some(HELPER_FLAG) {
        return Ok(run_helper(CLEAR_AFTER)?);
    }
    let app = App::new()?;
    // Lets Linux desktops match the window to its launcher. Works only once Slint is running.
    slint::set_xdg_app_id("usnpw-app")?;
    connect(&app);
    Ok(app.run()?)
}

/// Work done away from the window, because stretching a passphrase takes about a second.
enum Finished {
    Saved { path: PathBuf, generated: Option<Entry> },
    Opened(Vec<Entry>),
    Failed(String),
}

struct State {
    entries: Vec<Entry>,
    rows: Rc<VecModel<Row>>,
    clipboard: Option<ClipboardHelper>,
    cleared: Timer,
    sender: Sender<(u64, Finished)>,
    finished: Receiver<(u64, Finished)>,
    /// How often everything was cleared. Work started before the last time must not bring anything back.
    clears: u64,
}

impl State {
    fn show(&mut self, entries: Vec<Entry>) {
        let mut totals = HashMap::new();
        for entry in &entries {
            *totals.entry(entry.label).or_insert(0) += 1;
        }
        let mut seen = HashMap::new();
        let rows = entries.iter().map(|entry| Row {
            label: entry.label.into(),
            number: {
                let number = seen.entry(entry.label).or_insert(0);
                *number += 1;
                if totals[entry.label] > 1 { number.to_string().into() } else { SharedString::new() }
            },
            text: if entry.secret { HIDDEN.into() } else { entry.text.as_str().into() },
            secret: entry.secret,
            shown: false,
        });
        self.rows.set_vec(rows.collect::<Vec<_>>());
        self.entries = entries;
    }

    fn toggle(&self, index: usize) {
        let (Some(entry), Some(mut row)) = (self.entries.get(index), self.rows.row_data(index)) else { return };
        row.shown = !row.shown;
        row.text = if row.shown { entry.text.as_str().into() } else { HIDDEN.into() };
        self.rows.set_row_data(index, row);
    }

    fn copy(&mut self, index: usize) -> Result<&'static str, String> {
        let entry = self.entries.get(index).ok_or("nothing to copy")?;
        if self.clipboard.is_none() {
            let mut command = Command::new(std::env::current_exe().map_err(|error| error.to_string())?);
            command.arg(HELPER_FLAG);
            self.clipboard = Some(ClipboardHelper::start(command).map_err(|error| error.to_string())?);
        }
        let copied = self.clipboard.as_mut().map(|clipboard| clipboard.copy(&entry.text));
        if let Some(Err(error)) = copied {
            // Start afresh next time, in case the helper itself has died.
            self.clipboard = None;
            return Err(error.to_string());
        }
        Ok(entry.label)
    }

    fn clear(&mut self) -> Result<(), String> {
        self.show(Vec::new());
        self.clears += 1;
        self.cleared.stop();
        self.clipboard.as_mut().map_or(Ok(()), |clipboard| clipboard.clear()).map_err(|error| {
            self.clipboard = None;
            error.to_string()
        })
    }
}

fn say(app: &App, message: impl Into<SharedString>) {
    app.set_failed(false);
    app.set_status(message.into());
}

fn fail(app: &App, message: impl Into<SharedString>) {
    app.set_failed(true);
    app.set_status(message.into());
}

fn connect(app: &App) {
    let rows = Rc::new(VecModel::default());
    app.set_rows(ModelRc::from(rows.clone()));
    requests::fill_choices(app);
    requests::reset(app);

    let (sender, finished) = mpsc::channel();
    let state = Rc::new(RefCell::new(State {
        entries: Vec::new(),
        rows,
        clipboard: None,
        cleared: Timer::default(),
        sender,
        finished,
        clears: 0,
    }));
    // Gives each handler the window and the state, for as long as the window exists.
    let handler = |action: fn(&App, &mut State)| {
        let (app, state) = (app.as_weak(), state.clone());
        move || {
            if let Some(app) = app.upgrade() {
                action(&app, &mut state.borrow_mut());
            }
        }
    };
    let row_handler = |action: fn(&App, &mut State, usize)| {
        let (app, state) = (app.as_weak(), state.clone());
        move |index: i32| {
            if let (Some(app), Ok(index)) = (app.upgrade(), usize::try_from(index)) {
                action(&app, &mut state.borrow_mut(), index);
            }
        }
    };

    app.on_generate(handler(generate));
    app.on_toggle(row_handler(|_, state, index| state.toggle(index)));
    app.on_copy(row_handler(copy));
    app.on_begin_save(handler(|app, _| {
        app.global::<Form>().set_save_path(unused_path().to_string_lossy().as_ref().into());
        app.global::<Form>().set_saving(true);
    }));
    app.on_save(handler(save));
    app.on_open_file(handler(open));
    app.on_job_done(handler(job_done));
    app.on_clear_everything(handler(|app, state| {
        let result = state.clear();
        requests::reset(app);
        app.set_busy(false);
        match result {
            Ok(()) => say(app, "Everything is cleared."),
            Err(error) => fail(app, format!("The clipboard may still hold a password: {error}")),
        }
    }));
    // Asynchronous, because the window must keep running behind a dialog.
    let window = app.as_weak();
    app.on_browse_save(move || {
        let Some(app) = window.upgrade() else { return };
        let current = PathBuf::from(app.global::<Form>().get_save_path().as_str());
        let mut dialog = rfd::AsyncFileDialog::new().set_title("Save encrypted file").add_filter("age", &["age"]);
        if let Some(folder) = current.parent() {
            dialog = dialog.set_directory(folder);
        }
        if let Some(name) = current.file_name() {
            dialog = dialog.set_file_name(name.to_string_lossy());
        }
        pick(&app, dialog.save_file(), |form, path| form.set_save_path(path));
    });
    let window = app.as_weak();
    app.on_browse_open(move || {
        let Some(app) = window.upgrade() else { return };
        let dialog = rfd::AsyncFileDialog::new().set_title("Open encrypted file").add_filter("age", &["age"]);
        pick(&app, dialog.pick_file(), |form, path| form.set_open_path(path));
    });
}

/// Waits for a file dialog without blocking the window, then hands its answer to `set`.
fn pick(
    app: &App,
    dialog: impl Future<Output = Option<rfd::FileHandle>> + 'static,
    set: impl FnOnce(Form, SharedString) + 'static,
) {
    let app = app.as_weak();
    // This fails only when the program is already closing.
    let _ = slint::spawn_local(async move {
        if let (Some(file), Some(app)) = (dialog.await, app.upgrade()) {
            set(app.global::<Form>(), file.path().to_string_lossy().as_ref().into());
        }
    });
}

fn generate(app: &App, state: &mut State) {
    match requests::generate(app) {
        Ok((entries, note)) => {
            state.show(entries);
            say(app, note);
        }
        Err(error) => fail(app, error.to_string()),
    }
}

fn copy(app: &App, state: &mut State, index: usize) {
    match state.copy(index) {
        Ok(label) => {
            say(app, format!("{label} copied. The clipboard clears in {} seconds.", CLEAR_AFTER.as_secs()));
            let app = app.as_weak();
            state.cleared.start(slint::TimerMode::SingleShot, CLEAR_AFTER, move || {
                // Leave any newer message in place.
                if let Some(app) = app.upgrade().filter(|app| app.get_status().contains("The clipboard clears in")) {
                    say(&app, "The clipboard has been cleared.");
                }
            });
        }
        Err(error) => fail(app, format!("Not copied: {error}")),
    }
}

/// A file name in the user's documents that is not taken yet.
fn unused_path() -> PathBuf {
    let home = std::env::home_dir().unwrap_or_default();
    let documents = home.join("Documents");
    let folder = if documents.is_dir() { documents } else { home };
    (1..1000)
        .map(|n| folder.join(if n == 1 { "usnpw.age".to_owned() } else { format!("usnpw-{n}.age") }))
        .find(|path| !path.exists())
        .unwrap_or_default()
}

/// Runs `work` on another thread, then reports back through the `job-done` callback.
fn start(app: &App, state: &State, message: &str, work: impl FnOnce() -> Result<Finished, String> + Send + 'static) {
    app.set_busy(true);
    say(app, message);
    let (app, sender) = (app.as_weak(), state.sender.clone());
    let clears = state.clears;
    std::thread::spawn(move || {
        let _ = sender.send((clears, work().unwrap_or_else(Finished::Failed)));
        let _ = app.upgrade_in_event_loop(|app| app.invoke_job_done());
    });
}

fn save(app: &App, state: &mut State) {
    let form = app.global::<Form>();
    let path = PathBuf::from(form.get_save_path().trim());
    if path.as_os_str().is_empty() {
        return fail(app, "Choose a file to save to.");
    }
    if path.symlink_metadata().is_ok() {
        return fail(app, format!("{} already exists. Choose another name.", path.display()));
    }
    if form.get_save_passphrase() != form.get_save_repeat() {
        return fail(app, "The passphrases do not match.");
    }
    let mut passphrase = SecretString::from(form.get_save_passphrase().to_string());
    let mut generated = None;
    if passphrase.expose_secret().is_empty() {
        let format = Format::Passphrase { words: DEFAULT_PASSPHRASE_WORDS, delimiter: "-".to_owned() };
        match generate_passwords(&PasswordRequest::new(format)) {
            Ok(result) => {
                passphrase = SecretString::from(result.secrets[0].expose().to_owned());
                generated = Some(Entry::secret(requests::FILE_PASSPHRASE, result.secrets[0].expose()));
            }
            Err(error) => return fail(app, error.to_string()),
        }
    }
    let plaintext = requests::export_text(&state.entries);
    start(app, state, "Encrypting…", move || {
        let file = encrypt(plaintext.as_bytes(), &passphrase).map_err(|error| sentence(&error))?;
        write_new(&path, &file).map_err(|error| format!("{}: {error}", path.display()))?;
        Ok(Finished::Saved { path, generated })
    });
}

fn open(app: &App, state: &mut State) {
    let form = app.global::<Form>();
    let path = PathBuf::from(form.get_open_path().trim());
    let passphrase = SecretString::from(form.get_open_passphrase().to_string());
    if path.as_os_str().is_empty() {
        return fail(app, "Choose a file to open.");
    }
    start(app, state, "Opening…", move || {
        let file = read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let text = decrypt(&file, passphrase).map_err(|error| sentence(&error))?;
        let text = std::str::from_utf8(&text).map_err(|_| "This file does not hold text.")?;
        Ok(Finished::Opened(requests::read_export(text)))
    });
}

fn read(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut file = Vec::new();
    std::fs::File::open(path)?.take(MAX_FILE).read_to_end(&mut file)?;
    Ok(file)
}

fn sentence(error: &usnpw_export::Error) -> String {
    let text = error.to_string();
    let mut characters = text.chars();
    characters.next().map(|first| format!("{}{}.", first.to_uppercase(), characters.as_str())).unwrap_or_default()
}

fn job_done(app: &App, state: &mut State) {
    let Ok((clears, finished)) = state.finished.try_recv() else { return };
    let form = app.global::<Form>();
    if clears != state.clears {
        if let Finished::Saved { path, generated: Some(_) } = finished {
            let path = path.display();
            fail(app, format!("{path} was saved, but you cleared its passphrase. Nobody can open it, so delete it."));
        }
        return;
    }
    app.set_busy(false);
    match finished {
        Finished::Saved { path, generated } => {
            form.set_saving(false);
            form.set_save_passphrase(SharedString::new());
            form.set_save_repeat(SharedString::new());
            let saved = format!("Saved to {}.", path.display());
            match generated {
                None => say(app, saved),
                Some(passphrase) => {
                    let mut entries = std::mem::take(&mut state.entries);
                    entries.retain(|entry| entry.label != requests::FILE_PASSPHRASE);
                    entries.insert(0, passphrase);
                    state.show(entries);
                    say(
                        app,
                        format!(
                            "{saved} Its passphrase is the first result below. Keep it: without it the file cannot be opened."
                        ),
                    );
                }
            }
        }
        Finished::Opened(entries) => {
            form.set_open_passphrase(SharedString::new());
            say(app, format!("Opened. {} below.", requests::count(entries.len(), "result")));
            state.show(entries);
        }
        Finished::Failed(message) => fail(app, message),
    }
}

#[cfg(test)]
mod tests;
