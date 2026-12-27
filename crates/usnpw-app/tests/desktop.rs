//! These need a desktop, and use the real clipboard. Run them with `-- --ignored --test-threads=1`.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::process::{Command, Stdio};
use std::time::Duration;
use usnpw_clipboard::ClipboardHelper;

const APP: &str = env!("CARGO_BIN_EXE_usnpw-app");

/// Read afresh each time, as another program would.
fn clipboard() -> Option<String> {
    arboard::Clipboard::new().unwrap().get_text().ok().filter(|text| !text.is_empty())
}

fn helper() -> ClipboardHelper {
    let mut command = Command::new(APP);
    command.arg("--clipboard-helper");
    ClipboardHelper::start(command).unwrap()
}

#[test]
#[ignore = "needs a desktop"]
fn the_helper_clears_on_request_and_when_the_app_goes_away() {
    let mut helper = helper();
    helper.copy("first secret").unwrap();
    assert_eq!(clipboard().as_deref(), Some("first secret"));
    helper.copy("sécond\nsecret").unwrap();
    assert_eq!(clipboard().as_deref(), Some("sécond\nsecret"));
    helper.clear().unwrap();
    assert_eq!(clipboard(), None);
    helper.copy("third secret").unwrap();
    drop(helper);
    assert_eq!(clipboard(), None);
}

#[test]
#[ignore = "needs a desktop"]
fn the_window_opens_and_stays_open() {
    let mut app = Command::new(APP).stderr(Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_secs(4));
    let status = app.try_wait().unwrap();
    app.kill().ok();
    let output = app.wait_with_output().unwrap();
    assert!(status.is_none(), "{status:?}: {}", String::from_utf8_lossy(&output.stderr));
}
