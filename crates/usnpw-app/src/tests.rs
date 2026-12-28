//! Drives the real window through its accessibility tree, as a screen reader would.
#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery, init_no_event_loop, mock_elapsed_time};

fn window() -> App {
    init_no_event_loop();
    let app = App::new().unwrap();
    connect(&app);
    app.show().unwrap();
    app
}

fn find(app: &App, label: &str) -> ElementHandle {
    let mut found: Vec<_> = ElementHandle::find_by_accessible_label(app, label).collect();
    assert_eq!(found.len(), 1, "{label}");
    found.remove(0)
}

fn press(app: &App, label: &str) {
    let button = find(app, label);
    assert_eq!(button.accessible_enabled(), Some(true), "{label}");
    button.invoke_accessible_default_action();
}

fn rows(app: &App) -> Vec<Row> {
    app.get_rows().iter().collect()
}

fn wait(app: &App) {
    for _ in 0..600 {
        app.invoke_job_done();
        if !app.get_busy() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the work did not finish");
}

/// Everything a screen reader could read out.
fn spoken(app: &App) -> String {
    let elements = ElementQuery::from_root(app).match_descendants().find_all();
    let words = |element: &ElementHandle| {
        [element.accessible_label(), element.accessible_value(), element.accessible_description()]
    };
    elements.iter().flat_map(words).flatten().map(|text| text.to_string() + "\n").collect()
}

#[test]
fn a_secret_reaches_the_window_only_while_shown() {
    let app = window();
    press(&app, "Generate");
    let [username, password] = &rows(&app)[..] else { panic!("expected a username and a password") };
    assert!(!username.secret && password.secret);
    assert_eq!(password.text, HIDDEN);
    assert!(spoken(&app).contains("Password: hidden"));

    press(&app, "Show Password");
    let shown = rows(&app)[1].text.clone();
    assert_eq!(shown.chars().count(), 20);
    assert!(spoken(&app).contains(shown.as_str()));

    press(&app, "Hide Password");
    assert_eq!(rows(&app)[1].text, HIDDEN);
    assert!(!spoken(&app).contains(shown.as_str()));
}

#[test]
fn every_format_works_and_every_control_has_a_name() {
    let app = window();
    let form = app.global::<Form>();
    for tab in 0..5 {
        form.set_tab(tab);
        for format in 0..if tab == 1 { form.get_formats().row_count() as i32 } else { 1 } {
            form.set_format(format);
            mock_elapsed_time(Duration::from_millis(500));
            if tab != 4 {
                app.invoke_generate();
                assert!(!app.get_failed(), "{tab} {format}: {}", app.get_status());
                assert!(!rows(&app).is_empty());
            }
            app.invoke_begin_save();
            let mut names = Vec::new();
            for element in ElementQuery::from_root(&app).match_descendants().find_all() {
                let Some(role) = element.accessible_role() else { continue };
                let control = matches!(
                    role,
                    AccessibleRole::Button
                        | AccessibleRole::Checkbox
                        | AccessibleRole::Combobox
                        | AccessibleRole::Spinbox
                        | AccessibleRole::TextInput
                        | AccessibleRole::Tab
                );
                if control {
                    let name = element.accessible_label().unwrap_or_default();
                    assert!(!name.trim().is_empty(), "{tab} {format}: {role:?} at {:?}", element.absolute_position());
                    let place = (element.absolute_position(), element.size());
                    names.push((format!("{role:?}"), name, format!("{place:?}")));
                }
            }
            // One control can appear several times, once for each component it is built from.
            names.sort();
            names.dedup();
            let total = names.len();
            names.dedup_by(|a, b| (&a.0, &a.1) == (&b.0, &b.1));
            assert_eq!(names.len(), total, "two controls share a name: {names:?}");
        }
    }
}

#[test]
fn a_mistake_is_explained_and_keeps_the_results() {
    let app = window();
    let form = app.global::<Form>();
    form.set_tab(3);
    press(&app, "Generate");
    assert_eq!(rows(&app).len(), 10);
    form.set_min_length(30);
    press(&app, "Generate");
    assert!(app.get_failed() && !app.get_status().is_empty());
    assert_eq!(rows(&app).len(), 10);
}

#[test]
fn options_reach_the_generator() {
    let app = window();
    let form = app.global::<Form>();
    form.set_tab(1);
    form.set_password_count(3);
    form.set_password_length(40);
    form.set_charset("ab0O".into());
    form.set_no_lookalikes(true);
    form.set_group_size(10);
    form.set_group_separator("/".into());
    press(&app, "Generate");
    assert!(app.get_status().contains("weak"));
    for (index, _) in rows(&app).iter().enumerate() {
        app.invoke_toggle(index as i32);
    }
    let rows = rows(&app);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2].number, "3");
    for row in rows {
        assert_eq!(row.text.split('/').map(str::len).collect::<Vec<_>>(), [10, 10, 10, 10]);
        assert!(row.text.chars().all(|ch| "ab/".contains(ch)));
    }
}

#[test]
fn clearing_empties_results_and_every_field() {
    let app = window();
    let form = app.global::<Form>();
    press(&app, "Generate");
    form.set_not_containing("my name".into());
    form.set_open_passphrase("typed secret".into());
    form.set_save_passphrase("typed secret".into());
    form.set_password_length(64);
    press(&app, "Clear everything");
    assert!(rows(&app).is_empty());
    assert_eq!(form.get_not_containing(), "");
    assert_eq!(form.get_open_passphrase(), "");
    assert_eq!(form.get_save_passphrase(), "");
    assert_eq!(form.get_password_length(), 20);
    assert!(!app.get_failed());
}

#[test]
fn a_saved_login_opens_again() {
    let app = window();
    let form = app.global::<Form>();
    let folder = tempfile::tempdir().unwrap();
    let path: SharedString = folder.path().join("login.age").to_str().unwrap().into();
    press(&app, "Generate");
    app.invoke_toggle(1);
    let before: Vec<_> = rows(&app).into_iter().map(|row| row.text).collect();

    press(&app, "Save encrypted…");
    form.set_save_path(path.clone());
    press(&app, "Save file");
    wait(&app);
    assert!(!app.get_failed(), "{}", app.get_status());
    assert_eq!(rows(&app)[0].label, requests::FILE_PASSPHRASE);
    app.invoke_toggle(0);
    let passphrase = rows(&app)[0].text.clone();
    assert_eq!(passphrase.split('-').count(), 10);
    assert!(!std::fs::read(path.as_str()).unwrap().windows(10).any(|part| before[1].as_bytes().starts_with(part)));

    // A second save must not contain the passphrase of the first, or replace its file.
    press(&app, "Save encrypted…");
    form.set_save_path(path.clone());
    press(&app, "Save file");
    assert!(app.get_failed() && app.get_status().contains("already exists"));

    press(&app, "Clear everything");
    form.set_tab(4);
    form.set_open_path(path.clone());
    form.set_open_passphrase("not the passphrase".into());
    press(&app, "Open");
    wait(&app);
    assert!(app.get_failed() && rows(&app).is_empty());

    form.set_open_passphrase(passphrase);
    press(&app, "Open");
    wait(&app);
    assert_eq!(form.get_open_passphrase(), "");
    assert_eq!(rows(&app)[1].text, HIDDEN);
    app.invoke_toggle(1);
    assert_eq!(rows(&app).into_iter().map(|row| row.text).collect::<Vec<_>>(), before);
}

#[test]
fn nothing_comes_back_after_clearing() {
    let app = window();
    let form = app.global::<Form>();
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("late.age");
    press(&app, "Generate");
    press(&app, "Save encrypted…");
    form.set_save_path(path.to_str().unwrap().into());
    press(&app, "Save file");
    press(&app, "Clear everything");
    for _ in 0..600 {
        app.invoke_job_done();
        if app.get_failed() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(app.get_status().contains("delete it"), "{}", app.get_status());
    assert!(rows(&app).is_empty());
}

#[test]
fn exports_leave_out_an_earlier_file_passphrase() {
    let mut entries = requests::read_export("username: one\nusername: two\n");
    entries.insert(0, Entry::secret(requests::FILE_PASSPHRASE, "earlier"));
    assert_eq!(requests::export_text(&entries).as_str(), "one\ntwo\n");
}
