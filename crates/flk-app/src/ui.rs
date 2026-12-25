//! The windows. Everything here runs on the UI (main) thread; other threads
//! reach it through the `show_*` functions and [`refresh`], which post to the
//! Slint event loop. Slow work (unlocking, creating, copying) runs on worker
//! threads and reports back the same way.

use std::cell::RefCell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use vault_core::{BackupReport, CheckReport, KeysReplaced, Problem, RecoveryKey, Vault};
use zeroize::Zeroizing;

use crate::app::{check_new_password, overlaps, password_strength, App, VaultView};
use crate::moveinto::{move_into, Report};
use crate::system::{self, error_box, message_box, MB_ICONINFORMATION, MB_OK};
use crate::{actions, shell};

slint::include_modules!();

type AfterUnlock = Box<dyn FnOnce(&Rc<Ui>)>;

pub struct Ui {
    app: Arc<App>,
    main: MainWindow,
    unlock: UnlockDialog,
    create: CreateDialog,
    recover: RecoverDialog,
    password: PasswordDialog,
    settings: SettingsDialog,
    mover: MoveDialog,
    about: AboutDialog,
    care: CareDialog,
    keys: KeysDialog,
    restore: RestoreDialog,
    test_key: TestKeyDialog,
    restore_rows: Rc<VecModel<RestoreRow>>,
    /// The vault list shown in the main window, updated row by row so that
    /// buttons are not recreated (and clicks not lost) on every refresh.
    rows: Rc<VecModel<VaultRow>>,
    state: RefCell<State>,
}

#[derive(Default)]
struct State {
    unlock_path: Option<PathBuf>,
    after_unlock: Option<AfterUnlock>,
    /// Set to abandon the unlock under way.
    unlock_cancel: Arc<AtomicBool>,
    /// The vault just created, unlocked, until the wizard finishes.
    created: Option<(PathBuf, Vault)>,
    recovery_text: Zeroizing<String>,
    recover_path: Option<PathBuf>,
    password_path: Option<PathBuf>,
    care_path: Option<PathBuf>,
    care_cancel: Arc<AtomicBool>,
    keys_path: Option<PathBuf>,
    restore_path: Option<PathBuf>,
    /// The folder each row of the restore window opens.
    restore_folders: Vec<PathBuf>,
    /// The vault whose recovery key is being tested.
    test_key_path: Option<PathBuf>,
    keys_cancel: Arc<AtomicBool>,
    /// The new recovery key, until the user has saved it.
    keys_text: Zeroizing<String>,
    move_sources: Vec<PathBuf>,
    move_targets: Vec<PathBuf>,
    move_cancel: Arc<AtomicBool>,
    centered: HashSet<&'static str>,
}

thread_local! {
    static UI: RefCell<Option<Rc<Ui>>> = const { RefCell::new(None) };
}

fn with_ui<R>(f: impl FnOnce(&Rc<Ui>) -> R) -> Option<R> {
    let ui = UI.with(|u| u.borrow().clone());
    ui.map(|ui| f(&ui))
}

/// Runs `f` on the UI thread.
fn post(f: impl FnOnce(&Rc<Ui>) + Send + 'static) {
    let _ = slint::invoke_from_event_loop(move || {
        with_ui(f);
    });
}

fn hwnd(window: &slint::Window) -> isize {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let handle = window.window_handle();
    match handle.window_handle().map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(h)) => h.hwnd.get(),
        _ => 0,
    }
}

/// Shows a window, centred the first time, and brings it to the front.
fn present(ui: &Ui, id: &'static str, window: &slint::Window) {
    let _ = window.show();
    if ui.state.borrow_mut().centered.insert(id) {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN,
        };
        let size = window.size();
        // SAFETY: plain metric queries.
        let (sw, sh) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
        let x = (sw - size.width as i32).max(0) / 2;
        let y = (sh - size.height as i32).max(0) / 3;
        window.set_position(slint::PhysicalPosition::new(x, y));
    }
    system::bring_to_front(hwnd(window));
}

fn spawn(work: impl FnOnce() + Send + 'static) {
    std::thread::spawn(work);
}

pub fn init(app: Arc<App>) -> Result<(), slint::PlatformError> {
    let ui = Rc::new(Ui {
        app,
        main: MainWindow::new()?,
        unlock: UnlockDialog::new()?,
        create: CreateDialog::new()?,
        recover: RecoverDialog::new()?,
        password: PasswordDialog::new()?,
        settings: SettingsDialog::new()?,
        mover: MoveDialog::new()?,
        about: AboutDialog::new()?,
        care: CareDialog::new()?,
        keys: KeysDialog::new()?,
        restore: RestoreDialog::new()?,
        test_key: TestKeyDialog::new()?,
        restore_rows: Rc::new(VecModel::default()),
        rows: Rc::new(VecModel::default()),
        state: RefCell::new(State::default()),
    });
    ui.main.set_vaults(ModelRc::from(ui.rows.clone()));
    ui.restore.set_rows(ModelRc::from(ui.restore_rows.clone()));
    wire_main(&ui);
    wire_unlock(&ui);
    wire_create(&ui);
    wire_recover(&ui);
    wire_password(&ui);
    wire_settings(&ui);
    wire_move(&ui);
    wire_care(&ui);
    wire_keys(&ui);
    wire_restore(&ui);
    wire_test_key(&ui);
    refresh_now(&ui);
    UI.with(|u| *u.borrow_mut() = Some(ui));
    Ok(())
}

// ---------------------------------------------------------------- public API

pub fn show_main() {
    post(|ui| {
        refresh_now(ui);
        present(ui, "main", ui.main.window());
    });
}

/// Unlocks the vault at `path` (a vault folder or its `.flkvault` file),
/// adding it to the list first if it is new.
pub fn show_unlock(path: PathBuf) {
    post(move |ui| match ui.app.add_vault(&path) {
        Ok(entry) => open_unlock(ui, entry.path, None),
        Err(e) => error_box(0, &e),
    });
}

pub fn show_create() {
    post(open_create);
}

pub fn show_settings() {
    post(open_settings);
}

pub fn show_move(paths: Vec<PathBuf>) {
    post(move |ui| open_move(ui, paths));
}

pub fn refresh() {
    post(refresh_now);
}

/// Exits after locking everything, unless that would lose something.
pub fn request_exit() {
    post(|ui| {
        let d = &ui.create;
        if d.get_busy() || ui.state.borrow().created.is_some() {
            // The recovery key is shown only once.
            present(ui, "create", d.window());
            message_box(
                hwnd(d.window()),
                "Finish creating your vault",
                "File Locker cannot exit yet: save the recovery key of your new vault and press Finish first.\n\nWithout it, a forgotten password means losing your files.",
                MB_OK | system::MB_ICONWARNING,
            );
            return;
        }
        if ui.app.moving() {
            present(ui, "move", ui.mover.window());
            message_box(
                hwnd(ui.mover.window()),
                "Files are being moved",
                "File Locker cannot exit while it is moving files into a vault. Wait until it is done, or press Stop.",
                MB_OK | system::MB_ICONWARNING,
            );
            return;
        }
        if ui.care.get_state() == CARE_RUNNING {
            present(ui, "care", ui.care.window());
            message_box(
                hwnd(ui.care.window()),
                "File Locker is still working",
                "File Locker cannot exit while it checks or backs up a vault. Wait until it is done, or press Stop.",
                MB_OK | system::MB_ICONWARNING,
            );
            return;
        }
        let why = match ui.keys.get_state() {
            KEYS_RUNNING => Some("File Locker cannot exit while it replaces the keys of a vault. Wait until it is done, or press Stop."),
            KEYS_DONE => Some(SAVE_NEW_KEY),
            _ => None,
        };
        if let Some(why) = why {
            present(ui, "keys", ui.keys.window());
            message_box(
                hwnd(ui.keys.window()),
                "File Locker is not done yet",
                why,
                MB_OK | system::MB_ICONWARNING,
            );
            return;
        }
        actions::lock_all_in_background(ui.app.clone(), 0, quit);
    });
}

fn quit() {
    post(|ui| {
        for window in [
            ui.main.window(),
            ui.unlock.window(),
            ui.create.window(),
            ui.recover.window(),
            ui.password.window(),
            ui.settings.window(),
            ui.mover.window(),
            ui.about.window(),
            ui.care.window(),
            ui.keys.window(),
            ui.restore.window(),
            ui.test_key.window(),
        ] {
            let _ = window.hide();
        }
        let _ = slint::quit_event_loop();
    });
}

// ---------------------------------------------------------------- main window

// ---------------------------------------------------------------- test recovery key

fn open_test_key(ui: &Rc<Ui>, path: PathBuf) {
    let d = &ui.test_key;
    if d.get_busy() {
        present(ui, "test_key", d.window());
        return;
    }
    let name = ui.app.entry(&path).map(|e| e.name).unwrap_or_default();
    d.set_vault_name(name.into());
    d.set_key("".into());
    d.set_message("".into());
    d.set_tested(tested_note(ui, &path).into());
    ui.state.borrow_mut().test_key_path = Some(path);
    present(ui, "test_key", d.window());
    d.invoke_focus_first();
}

fn tested_note(ui: &Ui, path: &Path) -> String {
    match ui.app.recovery_tested(path) {
        Some(secs) => format!(
            "This vault's recovery key last worked on {}.",
            system::local_time(UNIX_EPOCH + Duration::from_secs(secs))
        ),
        None => "This vault's recovery key was not tested yet.".into(),
    }
}

fn wire_test_key(ui: &Rc<Ui>) {
    let d = &ui.test_key;
    d.on_test(|text| {
        with_ui(|ui| {
            let d = &ui.test_key;
            let Some(path) = ui.state.borrow().test_key_path.clone() else {
                return;
            };
            let text = Zeroizing::new(text.to_string());
            if text.trim().is_empty() {
                d.set_message("Type in the recovery key first.".into());
                d.set_message_is_error(true);
                return;
            }
            d.set_busy(true);
            d.set_message("".into());
            let app = ui.app.clone();
            spawn(move || {
                let result = app.test_recovery_key(&path, &text);
                post(move |ui| {
                    let d = &ui.test_key;
                    d.set_busy(false);
                    match result {
                        Ok(()) => {
                            // Not left on the screen once it served.
                            d.set_key("".into());
                            d.set_message("This recovery key works. Keep it where it is, safe and away from the vault.".into());
                            d.set_message_is_error(false);
                        }
                        Err(e) => {
                            d.set_message(e.into());
                            d.set_message_is_error(true);
                        }
                    }
                    d.set_tested(tested_note(ui, &path).into());
                });
            });
        });
    });
    d.on_dismiss(|| {
        with_ui(|ui| close_test_key(ui));
    });
    d.window().on_close_requested(|| {
        with_ui(|ui| close_test_key(ui));
        slint::CloseRequestResponse::HideWindow
    });
}

fn close_test_key(ui: &Ui) {
    let d = &ui.test_key;
    d.set_key("".into());
    d.set_message("".into());
    let _ = d.hide();
}

// ---------------------------------------------------------------- restore

fn open_restore(ui: &Rc<Ui>, path: PathBuf) {
    let d = &ui.restore;
    let entry = ui.app.entry(&path);
    let folder = entry.as_ref().and_then(|e| e.backup.clone());
    d.set_vault_name(entry.map(|e| e.name).unwrap_or_default().into());
    d.set_password("".into());
    d.set_message("".into());
    d.set_busy(false);
    d.set_location(
        folder
            .as_ref()
            .map(|f| f.display().to_string())
            .unwrap_or_default()
            .into(),
    );
    ui.state.borrow_mut().restore_path = Some(path);
    fill_restore(ui);
    present(ui, "restore", d.window());
    d.invoke_focus_first();
}

/// Lists the backup in the location field, and its earlier versions.
fn fill_restore(ui: &Ui) {
    let d = &ui.restore;
    let folder = PathBuf::from(d.get_location().trim());
    let mut rows = Vec::new();
    let mut folders = Vec::new();
    if folder.as_os_str().is_empty() {
        d.set_message("Choose the folder of the backup.".into());
        d.set_message_is_error(false);
    } else if !folder.join("backup.json").is_file() {
        d.set_message(format!("No backup was found in “{}”.", folder.display()).into());
        d.set_message_is_error(true);
    } else {
        let made = Vault::backup_time(&folder)
            .map(|t| format!("Made {}", system::local_time(t)))
            .unwrap_or_else(|| "Not completed".into());
        rows.push(RestoreRow {
            title: "Latest backup".into(),
            detail: made.into(),
            drive: ui.app.drive(&folder).unwrap_or_default().into(),
        });
        folders.push(folder.clone());
        for v in Vault::backup_versions(&folder) {
            rows.push(RestoreRow {
                title: format!("Replaced or deleted on {}", system::local_time(v.made)).into(),
                detail: format!(
                    "{}, as they were before that backup",
                    count(v.files, "file")
                )
                .into(),
                drive: ui.app.drive(&v.path).unwrap_or_default().into(),
            });
            folders.push(v.path);
        }
    }
    // Row by row, so that a button is not replaced just as it is clicked.
    use slint::Model;
    let model = &ui.restore_rows;
    for (i, row) in rows.iter().enumerate() {
        match model.row_data(i) {
            Some(old) if old == *row => {}
            Some(_) => model.set_row_data(i, row.clone()),
            None => model.push(row.clone()),
        }
    }
    while model.row_count() > rows.len() {
        model.remove(model.row_count() - 1);
    }
    ui.state.borrow_mut().restore_folders = folders;
}

fn wire_restore(ui: &Rc<Ui>) {
    let d = &ui.restore;
    d.on_browse(|| {
        with_ui(|ui| {
            if let Some(picked) = rfd::FileDialog::new()
                .set_title("Choose the folder of the backup")
                .pick_folder()
            {
                ui.restore.set_location(picked.display().to_string().into());
                ui.restore.set_message("".into());
                fill_restore(ui);
            }
        });
    });
    d.on_location_edited(|_| {
        with_ui(|ui| {
            ui.restore.set_message("".into());
            fill_restore(ui);
        });
    });
    d.on_open(|index| {
        with_ui(|ui| {
            let d = &ui.restore;
            let state = ui.state.borrow();
            let (Some(path), Some(folder)) = (
                state.restore_path.clone(),
                state.restore_folders.get(index as usize).cloned(),
            ) else {
                return;
            };
            drop(state);
            let password = Zeroizing::new(d.get_password().to_string());
            d.set_busy(true);
            d.set_message("Opening…".into());
            d.set_message_is_error(false);
            let app = ui.app.clone();
            spawn(move || {
                let result = app.open_backup(&path, &folder, password.as_bytes());
                post(move |ui| {
                    let d = &ui.restore;
                    d.set_busy(false);
                    match result {
                        Ok(drive) => {
                            d.set_message(
                                "Copy what you need back into the vault, then close the backup."
                                    .into(),
                            );
                            system::open_in_explorer(&format!("{drive}\\"));
                        }
                        Err(e) => {
                            d.set_message(e.into());
                            d.set_message_is_error(true);
                        }
                    }
                    fill_restore(ui);
                });
            });
        });
    });
    d.on_close_backup(|index| {
        with_ui(|ui| {
            let folder = ui
                .state
                .borrow()
                .restore_folders
                .get(index as usize)
                .cloned();
            if let Some(folder) = folder {
                // Read-only: nothing can be lost by closing it at once.
                ui.app.lock(&folder, true, false);
                fill_restore(ui);
            }
        });
    });
    d.on_dismiss(|| {
        with_ui(|ui| close_restore(ui));
    });
    d.window().on_close_requested(|| {
        with_ui(|ui| close_restore(ui));
        slint::CloseRequestResponse::HideWindow
    });
}

/// Hides the window. Backups that are open stay open until locked.
fn close_restore(ui: &Ui) {
    ui.restore.set_password("".into());
    let _ = ui.restore.hide();
}

fn refresh_now(ui: &Rc<Ui>) {
    // Backups may have been locked with everything else.
    if ui.restore.window().is_visible() {
        fill_restore(ui);
    }
    let rows: Vec<VaultRow> = ui
        .app
        .vaults()
        .into_iter()
        .map(|v| VaultRow {
            name: v.name.into(),
            path: v.path.display().to_string().into(),
            unlocked: v.unlocked,
            drive: v.drive.into(),
            busy: v.busy,
            backup: v.backup.into(),
        })
        .collect();
    ui.main.set_any_unlocked(rows.iter().any(|r| r.unlocked));
    use slint::Model;
    let model = &ui.rows;
    for (i, row) in rows.iter().enumerate() {
        match model.row_data(i) {
            Some(old) if old == *row => {}
            Some(_) => model.set_row_data(i, row.clone()),
            None => model.push(row.clone()),
        }
    }
    while model.row_count() > rows.len() {
        model.remove(model.row_count() - 1);
    }
}

fn status(ui: &Ui, text: &str, is_error: bool) {
    ui.main.set_status(text.into());
    ui.main.set_status_is_error(is_error);
}

fn vault_at(ui: &Ui, index: i32) -> Option<VaultView> {
    ui.app
        .vaults()
        .into_iter()
        .nth(usize::try_from(index).ok()?)
}

fn wire_main(ui: &Rc<Ui>) {
    ui.main.on_unlock(|i| {
        with_ui(|ui| {
            if let Some(v) = vault_at(ui, i) {
                open_unlock(ui, v.path, None);
            }
        });
    });
    ui.main.on_open(|i| {
        with_ui(|ui| {
            if let Some(v) = vault_at(ui, i).filter(|v| v.unlocked) {
                system::open_in_explorer(&format!("{}\\", v.drive));
            }
        });
    });
    ui.main.on_lock(|i| {
        with_ui(|ui| {
            if let Some(v) = vault_at(ui, i) {
                status(ui, "", false);
                actions::lock_in_background(
                    ui.app.clone(),
                    v.path,
                    hwnd(ui.main.window()),
                    true,
                    || {},
                );
            }
        });
    });
    ui.main.on_show_folder(|i| {
        with_ui(|ui| {
            let Some(v) = vault_at(ui, i) else { return };
            if v.path.is_dir() {
                system::open_in_explorer(&v.path.display().to_string());
            } else {
                let text = format!("The vault folder “{}” was not found.", v.path.display());
                status(ui, &text, true);
            }
        });
    });
    ui.main.on_check(|i| {
        with_ui(|ui| start_care(ui, i, false));
    });
    ui.main.on_back_up(|i| {
        with_ui(|ui| start_care(ui, i, true));
    });
    ui.main.on_restore(|i| {
        with_ui(|ui| {
            if let Some(v) = vault_at(ui, i) {
                open_restore(ui, v.path);
            }
        });
    });
    ui.main.on_test_key(|i| {
        with_ui(|ui| {
            if let Some(v) = vault_at(ui, i) {
                open_test_key(ui, v.path);
            }
        });
    });
    ui.main.on_change_password(|i| {
        with_ui(|ui| {
            if let Some(v) = vault_at(ui, i) {
                open_password(ui, v);
            }
        });
    });
    ui.main.on_replace_keys(|i| {
        with_ui(|ui| {
            let Some(v) = vault_at(ui, i) else { return };
            if ui.keys.get_state() != KEYS_READY {
                present(ui, "keys", ui.keys.window());
                return;
            }
            when_locked(ui, v, "replaces the keys of", open_keys);
        });
    });
    ui.main.on_remove(|i| {
        with_ui(|ui| {
            let Some(v) = vault_at(ui, i) else { return };
            let text = format!(
                "Remove “{}” from the list?\n\nThe vault folder and the files in it are not deleted. You can add it back with “Add existing”.",
                v.name
            );
            if message_box(hwnd(ui.main.window()), "Remove vault", &text, system::MB_YESNO | system::MB_ICONWARNING | system::MB_DEFBUTTON2) == system::IDYES {
                match ui.app.remove_vault(&v.path) {
                    Ok(()) => status(ui, &format!("Removed “{}” from the list.", v.name), false),
                    Err(e) => status(ui, &e, true),
                }
            }
        });
    });
    ui.main.on_create(|| {
        with_ui(open_create);
    });
    ui.main.on_add_existing(|| {
        with_ui(|ui| {
            let Some(folder) = rfd::FileDialog::new()
                .set_title("Choose the vault folder")
                .pick_folder()
            else {
                return;
            };
            match ui.app.add_vault(&folder) {
                Ok(entry) => status(ui, &format!("Added “{}”.", entry.name), false),
                Err(e) => status(ui, &e, true),
            }
        });
    });
    ui.main.on_settings(|| {
        with_ui(open_settings);
    });
    ui.main.on_lock_all(|| {
        with_ui(|ui| {
            status(ui, "", false);
            actions::lock_all_in_background(ui.app.clone(), hwnd(ui.main.window()), || {});
        });
    });
}

// ---------------------------------------------------------------- unlock

fn open_unlock(ui: &Rc<Ui>, path: PathBuf, after: Option<AfterUnlock>) {
    if let Some(drive) = ui.app.drive(&path) {
        match after {
            Some(after) => after(ui),
            None => system::open_in_explorer(&format!("{drive}\\")),
        }
        return;
    }
    let name = ui
        .app
        .entry(&path)
        .map(|e| e.name)
        .unwrap_or_else(|| path.display().to_string());
    let d = &ui.unlock;
    if d.get_busy() {
        // Another unlock is under way; do not mix the two up.
        present(ui, "unlock", d.window());
        return;
    }
    d.set_vault_name(name.into());
    d.set_vault_path(path.display().to_string().into());
    d.set_error("".into());
    d.set_busy(false);
    d.set_password("".into());
    {
        let mut st = ui.state.borrow_mut();
        st.unlock_path = Some(path);
        st.after_unlock = after;
    }
    present(ui, "unlock", d.window());
    d.invoke_focus_password();
}

/// Closes the unlock window and abandons an unlock under way.
fn cancel_unlock(ui: &Ui) {
    {
        let mut st = ui.state.borrow_mut();
        st.after_unlock = None;
        st.unlock_cancel.store(true, Ordering::SeqCst);
    }
    ui.unlock.set_password("".into());
    ui.unlock.set_busy(false);
    let _ = ui.unlock.hide();
}

fn wire_unlock(ui: &Rc<Ui>) {
    ui.unlock.on_unlock(|password| {
        with_ui(|ui| {
            let Some(path) = ui.state.borrow().unlock_path.clone() else {
                return;
            };
            let password = Zeroizing::new(password.to_string());
            let d = &ui.unlock;
            d.set_password("".into());
            d.set_error("".into());
            d.set_busy(true);
            let app = ui.app.clone();
            let cancel = Arc::new(AtomicBool::new(false));
            ui.state.borrow_mut().unlock_cancel = cancel.clone();
            spawn(move || {
                let result = app.unlock(&path, password.as_bytes(), &cancel);
                if result.is_ok() && app.keys_in_doubt(&path) {
                    crate::shell::notify(
                        "This vault needs attention",
                        "Part of what your password and recovery key open is damaged. Your files are fine, but lock the vault and choose “Replace keys…” in its ••• menu soon.",
                    );
                }
                post(move |ui| {
                    if !cancel.load(Ordering::SeqCst) {
                        finish_unlock(ui, result);
                    } else if result.is_ok() {
                        // Cancelled at the very last moment: undo it.
                        actions::lock_in_background(ui.app.clone(), path, 0, false, || {});
                    }
                });
            });
        });
    });
    ui.unlock.on_cancel(|| {
        with_ui(|ui| cancel_unlock(ui));
    });
    ui.unlock.window().on_close_requested(|| {
        with_ui(|ui| cancel_unlock(ui));
        slint::CloseRequestResponse::HideWindow
    });
    ui.unlock.on_forgot(|| {
        with_ui(|ui| {
            let Some(path) = ui.state.borrow().unlock_path.clone() else {
                return;
            };
            cancel_unlock(ui);
            open_recover(ui, path);
        });
    });
}

fn finish_unlock(ui: &Rc<Ui>, result: Result<String, String>) {
    let d = &ui.unlock;
    d.set_busy(false);
    match result {
        Ok(drive) => {
            let _ = d.hide();
            let after = ui.state.borrow_mut().after_unlock.take();
            match after {
                Some(after) => after(ui),
                None if ui.app.settings().open_explorer => {
                    system::open_in_explorer(&format!("{drive}\\"))
                }
                None => {}
            }
        }
        Err(mut e) => {
            if system::caps_lock_on() {
                e.push_str(" Caps Lock is on.");
            }
            d.set_error(e.into());
            d.invoke_focus_password();
        }
    }
}

// ---------------------------------------------------------------- create

fn open_create(ui: &Rc<Ui>) {
    let d = &ui.create;
    if ui.state.borrow().created.is_none() && !d.get_busy() {
        d.set_page(0);
        d.set_name("My Vault".into());
        d.set_location(system::documents_dir().display().to_string().into());
        d.set_password("".into());
        d.set_confirm("".into());
        d.set_strength("".into());
        d.set_strength_level(0);
        d.set_error("".into());
        d.set_saved(false);
        d.set_unlock_now(true);
        d.set_key_note("".into());
    }
    present(ui, "create", d.window());
}

fn clear_create_passwords(ui: &Ui) {
    ui.create.set_password("".into());
    ui.create.set_confirm("".into());
}

fn wire_create(ui: &Rc<Ui>) {
    ui.create.on_browse(|| {
        with_ui(|ui| {
            let current = ui.create.get_location().to_string();
            let mut dialog = rfd::FileDialog::new().set_title("Choose where to create the vault");
            if Path::new(&current).is_dir() {
                dialog = dialog.set_directory(&current);
            }
            if let Some(folder) = dialog.pick_folder() {
                ui.create.set_location(folder.display().to_string().into());
            }
        });
    });
    ui.create.on_password_edited(|text| {
        with_ui(|ui| {
            let (level, label) = password_strength(&text);
            ui.create.set_strength_level(level);
            ui.create.set_strength(label.into());
        });
    });
    ui.create.on_create(|name, location, password, confirm| {
        with_ui(|ui| {
            let d = &ui.create;
            let password = Zeroizing::new(password.to_string());
            if let Err(e) = check_new_password(&password, &confirm) {
                d.set_error(e.into());
                return;
            }
            d.set_error("".into());
            d.set_busy(true);
            let app = ui.app.clone();
            let (name, location) = (name.to_string(), PathBuf::from(location.to_string()));
            spawn(move || {
                let result = app.create_vault(&location, &name, password.as_bytes());
                post(move |ui| finish_create(ui, result));
            });
        });
    });
    ui.create.on_copy_key(|| {
        with_ui(|ui| {
            let text = ui.state.borrow().recovery_text.clone();
            let d = &ui.create;
            d.set_key_note(copy_recovery_key(hwnd(d.window()), &text).into());
        });
    });
    ui.create.on_save_key(|| {
        with_ui(|ui| {
            let d = &ui.create;
            let (path, text) = {
                let st = ui.state.borrow();
                let path = st.created.as_ref().map(|(p, _)| p.clone());
                (path.unwrap_or_default(), st.recovery_text.clone())
            };
            if save_recovery_key(hwnd(d.window()), d.get_name().trim(), &path, &text) {
                d.set_key_note("Saved.".into());
            }
        });
    });
    ui.create.on_finish(|unlock_now| {
        with_ui(|ui| finish_wizard(ui, unlock_now));
    });
    ui.create.on_cancel(|| {
        with_ui(|ui| {
            clear_create_passwords(ui);
            let _ = ui.create.hide();
        });
    });
    ui.create.window().on_close_requested(|| {
        with_ui(|ui| {
            let d = &ui.create;
            if d.get_busy() {
                return slint::CloseRequestResponse::KeepWindowShown;
            }
            if d.get_page() == 1 {
                if !d.get_saved() {
                    message_box(
                        hwnd(d.window()),
                        "Save your recovery key",
                        "Your vault is created. Save its recovery key, then tick “I saved my recovery key” and press Finish.\n\nWithout it, a forgotten password means losing your files.",
                        MB_OK | system::MB_ICONWARNING,
                    );
                    return slint::CloseRequestResponse::KeepWindowShown;
                }
                finish_wizard(ui, false);
            }
            clear_create_passwords(ui);
            slint::CloseRequestResponse::HideWindow
        })
        .unwrap_or_default()
    });
}

/// A recovery key in two lines.
fn key_lines(text: &str) -> (SharedString, SharedString) {
    let groups: Vec<&str> = text.split('-').collect();
    let (first, second) = groups.split_at(groups.len().div_ceil(2));
    (first.join("-").into(), second.join("-").into())
}

/// Returns what to tell the user.
fn copy_recovery_key(owner: isize, text: &str) -> &'static str {
    if system::set_secret_clipboard(owner, text) {
        "Copied. Now paste it somewhere safe."
    } else {
        "Could not copy."
    }
}

/// Asks where to save the recovery key. Returns whether it was saved.
fn save_recovery_key(owner: isize, name: &str, vault: &Path, key: &str) -> bool {
    let Some(file) = rfd::FileDialog::new()
        .set_title("Save the recovery key")
        .set_file_name(format!("{name} recovery key.txt"))
        .add_filter("Text file", &["txt"])
        .save_file()
    else {
        return false;
    };
    let text = Zeroizing::new(format!(
        "File Locker recovery key\r\n\r\nVault: {name}\r\nFolder: {}\r\n\r\nRecovery key:\r\n{key}\r\n\r\nUse it in File Locker with \"Forgot password?\" to set a new password.\r\nKeep this file somewhere safe and away from the vault.\r\n",
        vault.display(),
    ));
    match std::fs::write(&file, text.as_bytes()) {
        Ok(()) => true,
        Err(e) => {
            error_box(owner, &format!("Could not save the file: {e}"));
            false
        }
    }
}

fn finish_create(ui: &Rc<Ui>, result: Result<(PathBuf, Vault, RecoveryKey), String>) {
    let d = &ui.create;
    d.set_busy(false);
    match result {
        Ok((root, vault, key)) => {
            let text = key.to_display_string();
            let (line_1, line_2) = key_lines(&text);
            d.set_key_line_1(line_1);
            d.set_key_line_2(line_2);
            d.set_password("".into());
            d.set_confirm("".into());
            d.set_saved(false);
            d.set_page(1);
            let mut st = ui.state.borrow_mut();
            st.recovery_text = text;
            st.created = Some((root, vault));
        }
        Err(e) => d.set_error(e.into()),
    }
}

fn finish_wizard(ui: &Rc<Ui>, unlock_now: bool) {
    let created = {
        let mut st = ui.state.borrow_mut();
        st.recovery_text = Zeroizing::default();
        st.created.take()
    };
    let d = &ui.create;
    d.set_key_line_1("".into());
    d.set_key_line_2("".into());
    d.set_page(0);
    let _ = d.hide();
    let Some((root, vault)) = created else { return };
    status(
        ui,
        "To be sure that your recovery key was saved correctly, choose “Test recovery key…” in the vault’s ••• menu and type it in from where you keep it.",
        false,
    );
    if unlock_now {
        let app = ui.app.clone();
        let epoch = app.lock_epoch();
        spawn(move || {
            let result = app.mount_vault(&root, vault, epoch);
            post(move |ui| match result {
                Ok(drive) if ui.app.settings().open_explorer => {
                    system::open_in_explorer(&format!("{drive}\\"))
                }
                Ok(_) => {}
                Err(e) => status(ui, &e, true),
            });
        });
    }
    refresh_now(ui);
    present(ui, "main", ui.main.window());
}

// ---------------------------------------------------------------- recovery

fn open_recover(ui: &Rc<Ui>, path: PathBuf) {
    let d = &ui.recover;
    if d.get_busy() {
        present(ui, "recover", d.window());
        return;
    }
    let name = ui
        .app
        .entry(&path)
        .map(|e| e.name)
        .unwrap_or_else(|| path.display().to_string());
    d.set_vault_name(name.into());
    d.set_key("".into());
    d.set_password("".into());
    d.set_confirm("".into());
    d.set_error("".into());
    d.set_busy(false);
    ui.state.borrow_mut().recover_path = Some(path);
    present(ui, "recover", d.window());
    d.invoke_focus_first();
}

fn close_recover(ui: &Ui) {
    let d = &ui.recover;
    d.set_key("".into());
    d.set_password("".into());
    d.set_confirm("".into());
    let _ = d.hide();
}

fn wire_recover(ui: &Rc<Ui>) {
    ui.recover.on_reset(|key, password, confirm| {
        with_ui(|ui| {
            let d = &ui.recover;
            let Some(path) = ui.state.borrow().recover_path.clone() else { return };
            let password = Zeroizing::new(password.to_string());
            if let Err(e) = check_new_password(&password, &confirm) {
                d.set_error(e.into());
                return;
            }
            let key = Zeroizing::new(key.to_string());
            d.set_error("".into());
            d.set_busy(true);
            let app = ui.app.clone();
            let epoch = app.lock_epoch();
            spawn(move || {
                // Reset, then unlock straight away: that is what the user wanted.
                let result = app
                    .recover(&path, &key, password.as_bytes())
                    .map(|vault| app.mount_vault(&path, vault, epoch).ok());
                post(move |ui| {
                    let d = &ui.recover;
                    d.set_busy(false);
                    match result {
                        Ok(drive) => {
                            close_recover(ui);
                            let name = d.get_vault_name();
                            match drive {
                                Some(drive) => {
                                    status(ui, &format!("New password set. “{name}” is unlocked as {drive}."), false);
                                    if ui.app.settings().open_explorer {
                                        system::open_in_explorer(&format!("{drive}\\"));
                                    }
                                }
                                None => status(ui, &format!("New password set for “{name}”. Unlock it with the new password."), false),
                            }
                        }
                        Err(e) => d.set_error(e.into()),
                    }
                });
            });
        });
    });
    ui.recover.on_cancel(|| {
        with_ui(|ui| close_recover(ui));
    });
    ui.recover.window().on_close_requested(|| {
        with_ui(|ui| close_recover(ui));
        slint::CloseRequestResponse::HideWindow
    });
}

// ---------------------------------------------------------------- change password

fn open_password(ui: &Rc<Ui>, vault: VaultView) {
    let d = &ui.password;
    if d.get_busy() {
        present(ui, "password", d.window());
        return;
    }
    d.set_vault_name(vault.name.into());
    d.set_current("".into());
    d.set_password("".into());
    d.set_confirm("".into());
    d.set_error("".into());
    d.set_busy(false);
    ui.state.borrow_mut().password_path = Some(vault.path);
    present(ui, "password", d.window());
    d.invoke_focus_first();
}

fn close_password(ui: &Ui) {
    let d = &ui.password;
    d.set_current("".into());
    d.set_password("".into());
    d.set_confirm("".into());
    let _ = d.hide();
}

fn wire_password(ui: &Rc<Ui>) {
    ui.password.on_change(|current, password, confirm| {
        with_ui(|ui| {
            let d = &ui.password;
            let Some(path) = ui.state.borrow().password_path.clone() else { return };
            let password = Zeroizing::new(password.to_string());
            if let Err(e) = check_new_password(&password, &confirm) {
                d.set_error(e.into());
                return;
            }
            let current = Zeroizing::new(current.to_string());
            d.set_error("".into());
            d.set_busy(true);
            let app = ui.app.clone();
            spawn(move || {
                let result = app.change_password(&path, current.as_bytes(), password.as_bytes());
                post(move |ui| {
                    let d = &ui.password;
                    d.set_busy(false);
                    match result {
                        Ok(()) => {
                            close_password(ui);
                            let name = d.get_vault_name();
                            status(ui, &format!("Password changed for “{name}”."), false);
                            message_box(
                                hwnd(ui.main.window()),
                                "Password changed",
                                &format!("The password of “{name}” was changed. Your recovery key still works."),
                                MB_OK | MB_ICONINFORMATION,
                            );
                        }
                        Err(e) => d.set_error(e.into()),
                    }
                });
            });
        });
    });
    ui.password.on_cancel(|| {
        with_ui(|ui| close_password(ui));
    });
    ui.password.window().on_close_requested(|| {
        with_ui(|ui| close_password(ui));
        slint::CloseRequestResponse::HideWindow
    });
}

// ---------------------------------------------------------------- settings

fn open_settings(ui: &Rc<Ui>) {
    let s = ui.app.settings();
    let d = &ui.settings;
    d.set_lock_on_sleep(s.lock_on_sleep);
    d.set_lock_on_windows_lock(s.lock_on_windows_lock);
    d.set_idle_enabled(s.idle_minutes > 0);
    d.set_idle_minutes(if s.idle_minutes > 0 {
        s.idle_minutes as i32
    } else {
        15
    });
    d.set_open_explorer(s.open_explorer);
    d.set_hotkey(s.hotkey);
    d.set_auto_backup(s.auto_backup);
    d.set_start_with_windows(system::starts_with_windows());
    d.set_version(env!("CARGO_PKG_VERSION").into());
    d.set_winfsp(
        if flk_mount::winfsp_available() {
            "WinFsp installed"
        } else {
            "WinFsp is NOT installed: vaults cannot be opened as drives"
        }
        .into(),
    );
    present(ui, "settings", d.window());
}

fn wire_settings(ui: &Rc<Ui>) {
    ui.settings.on_save(|| {
        with_ui(|ui| {
            let d = &ui.settings;
            let idle = if d.get_idle_enabled() {
                d.get_idle_minutes().clamp(1, 240) as u32
            } else {
                0
            };
            let hotkey = d.get_hotkey();
            let result = ui.app.update_settings(|s| {
                s.lock_on_sleep = d.get_lock_on_sleep();
                s.lock_on_windows_lock = d.get_lock_on_windows_lock();
                s.idle_minutes = idle;
                s.open_explorer = d.get_open_explorer();
                s.hotkey = hotkey;
                s.auto_backup = d.get_auto_backup();
            });
            let startup = if d.get_start_with_windows() != system::starts_with_windows() {
                system::set_start_with_windows(d.get_start_with_windows())
            } else {
                Ok(())
            };
            shell::set_hotkey(hotkey);
            match result.and(startup) {
                Ok(()) => {
                    let _ = d.hide();
                }
                Err(e) => error_box(hwnd(d.window()), &e),
            }
        });
    });
    ui.settings.on_cancel(|| {
        with_ui(|ui| {
            let _ = ui.settings.hide();
        });
    });
    ui.settings.on_about(|| {
        with_ui(|ui| {
            ui.about.set_version(env!("CARGO_PKG_VERSION").into());
            present(ui, "about", ui.about.window());
        });
    });
    ui.about.on_dismiss(|| {
        with_ui(|ui| {
            let _ = ui.about.hide();
        });
    });
}

// ---------------------------------------------------------------- move into vault

/// `(item lines, "from" line)` for the move window: names, not full paths.
fn describe_sources(sources: &[PathBuf]) -> (String, String) {
    const SHOWN: usize = 4;
    let mut lines: Vec<String> = sources
        .iter()
        .take(SHOWN)
        .map(|p| {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.display().to_string());
            if p.is_dir() {
                format!("📁 {name}")
            } else {
                format!("📄 {name}")
            }
        })
        .collect();
    if sources.len() > SHOWN {
        lines.push(format!("…and {} more", sources.len() - SHOWN));
    }
    let parents: HashSet<_> = sources.iter().filter_map(|p| p.parent()).collect();
    let from = match parents.into_iter().collect::<Vec<_>>().as_slice() {
        [one] => format!("From {}", one.display()),
        [] => String::new(),
        _ => "From several folders".to_string(),
    };
    (lines.join("\n"), from)
}

fn open_move(ui: &Rc<Ui>, paths: Vec<PathBuf>) {
    let d = &ui.mover;
    if ui.app.moving() {
        error_box(
            hwnd(d.window()),
            "A move is already in progress. Wait for it to finish, then try again.",
        );
        return;
    }
    // Explorer starts one process per selected item; collect them all.
    if d.get_state() == 2 {
        ui.state.borrow_mut().move_sources.clear();
    }
    {
        let mut st = ui.state.borrow_mut();
        for path in paths {
            let path = std::path::absolute(&path).unwrap_or(path);
            if !st.move_sources.contains(&path) {
                st.move_sources.push(path);
            }
        }
    }
    let vaults = ui.app.vaults();
    let names: Vec<SharedString> = vaults
        .iter()
        .map(|v| {
            if v.unlocked {
                format!("{} (unlocked, {})", v.name, v.drive)
            } else {
                v.name.clone()
            }
            .into()
        })
        .collect();
    let preferred = vaults.iter().position(|v| v.unlocked).unwrap_or(0);
    let sources = ui.state.borrow().move_sources.clone();
    let (items, from) = describe_sources(&sources);
    d.set_sources(items.into());
    d.set_from(from.into());
    d.set_source_count(sources.len() as i32);
    d.set_vault_names(ModelRc::new(VecModel::from(names)));
    d.set_vault_index(preferred as i32);
    d.set_state(0);
    d.set_progress(0.0);
    d.set_status(
        if vaults.is_empty() {
            "Create a vault first."
        } else {
            ""
        }
        .into(),
    );
    d.set_status_is_error(false);
    ui.state.borrow_mut().move_targets = vaults.into_iter().map(|v| v.path).collect();
    present(ui, "move", d.window());
}

fn wire_move(ui: &Rc<Ui>) {
    ui.mover.on_move(|index| {
        with_ui(|ui| {
            let Some(target) = ui.state.borrow().move_targets.get(index as usize).cloned() else {
                return;
            };
            let sources = ui.state.borrow().move_sources.clone();
            if let Some(bad) = sources.iter().find(|s| overlaps(s, &target)) {
                error_box(hwnd(ui.mover.window()), &format!(
                    "“{}” is part of the vault's own folder (or contains it) and cannot be moved into it.",
                    bad.display()
                ));
                return;
            }
            if let Some(drive) = ui.app.drive(&target) {
                if let Some(bad) = sources.iter().find(|s| system::is_on_drive(s, &drive)) {
                    error_box(hwnd(ui.mover.window()), &format!("“{}” is already in this vault.", bad.display()));
                    return;
                }
            }
            let then = target.clone();
            open_unlock(ui, target, Some(Box::new(move |ui| start_move(ui, then))));
        });
    });
    ui.mover.on_cancel(|| {
        with_ui(|ui| ui.state.borrow().move_cancel.store(true, Ordering::Relaxed));
    });
    ui.mover.on_dismiss(|| {
        with_ui(|ui| {
            if !ui.app.moving() {
                ui.state.borrow_mut().move_sources.clear();
                let _ = ui.mover.hide();
            }
        });
    });
    ui.mover.window().on_close_requested(|| {
        with_ui(|ui| {
            if ui.app.moving() {
                return slint::CloseRequestResponse::KeepWindowShown;
            }
            ui.state.borrow_mut().move_sources.clear();
            slint::CloseRequestResponse::HideWindow
        })
        .unwrap_or_default()
    });
}

fn start_move(ui: &Rc<Ui>, target: PathBuf) {
    let Some(drive) = ui.app.drive(&target) else {
        return;
    };
    let vault_name = ui.app.entry(&target).map(|e| e.name).unwrap_or_default();
    let cancel = Arc::new(AtomicBool::new(false));
    let sources = {
        let mut st = ui.state.borrow_mut();
        st.move_cancel = cancel.clone();
        st.move_sources.clone()
    };
    ui.app.set_moving(true);
    let d = &ui.mover;
    d.set_state(1);
    d.set_progress(0.0);
    d.set_status("Starting…".into());
    d.set_status_is_error(false);
    present(ui, "move", d.window());
    spawn(move || {
        let dest = PathBuf::from(format!("{drive}\\"));
        let mut last = Instant::now() - Duration::from_secs(1);
        let report = move_into(&sources, &dest, &cancel, &mut |p| {
            if last.elapsed() >= Duration::from_millis(100) {
                last = Instant::now();
                let fraction = if p.total == 0 {
                    0.0
                } else {
                    p.done as f32 / p.total as f32
                };
                let current = Path::new(&p.current)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                post(move |ui| {
                    ui.mover.set_progress(fraction);
                    ui.mover.set_status(format!("Copying {current}…").into());
                });
            }
        });
        post(move |ui| finish_move(ui, &vault_name, &drive, report));
    });
}

fn finish_move(ui: &Rc<Ui>, vault: &str, drive: &str, report: Report) {
    let d = &ui.mover;
    ui.app.set_moving(false);
    ui.state.borrow_mut().move_sources = report.kept.iter().map(|(p, _)| p.clone()).collect();
    d.set_state(2);
    d.set_progress(1.0);
    let moved = report.moved.len();
    let mut text = match moved {
        0 => "Nothing was moved.".to_string(),
        1 => format!("Moved 1 item into “{vault}” ({drive})."),
        n => format!("Moved {n} items into “{vault}” ({drive})."),
    };
    if report.cancelled {
        text.push_str(" Stopped before the end; the rest stayed where it was.");
    }
    let problems: Vec<_> = report
        .kept
        .iter()
        .filter(|(_, why)| why != "stopped")
        .collect();
    for (path, why) in problems.iter().take(4) {
        text.push_str(&format!("\n• {} was kept: {why}.", path.display()));
    }
    d.set_status(text.into());
    d.set_status_is_error(!problems.is_empty());
    if moved > 0 && ui.app.settings().open_explorer {
        system::open_in_explorer(&format!("{drive}\\"));
    }
}

// ---------------------------------------------------------------- check and back up

const CARE_READY: i32 = 0;
const CARE_RUNNING: i32 = 1;
const CARE_DONE: i32 = 2;

/// Opens the check or backup window, first locking the vault if need be.
fn start_care(ui: &Rc<Ui>, index: i32, backup: bool) {
    let Some(v) = vault_at(ui, index) else { return };
    if ui.care.get_state() == CARE_RUNNING {
        present(ui, "care", ui.care.window());
        return;
    }
    let doing = if backup { "backs up" } else { "checks" };
    when_locked(ui, v, doing, move |ui, path| open_care(ui, path, backup));
}

/// Runs `then` once the vault is locked, asking first if it is not.
fn when_locked(
    ui: &Rc<Ui>,
    v: VaultView,
    doing: &str,
    then: impl FnOnce(&Rc<Ui>, PathBuf) + Send + 'static,
) {
    if !v.unlocked {
        then(ui, v.path);
        return;
    }
    let text = format!(
        "“{}” has to be locked while File Locker {doing} it.\n\nLock it now?",
        v.name
    );
    let owner = hwnd(ui.main.window());
    let style = system::MB_YESNO | MB_ICONINFORMATION;
    if message_box(owner, "Lock the vault first", &text, style) == system::IDYES {
        let path = v.path.clone();
        // Not backed up now: what comes next needs the vault.
        actions::lock_in_background(ui.app.clone(), v.path, owner, false, move || {
            post(move |ui| then(ui, path));
        });
    }
}

/// Shows progress a few times a second, until `cancel` is set.
fn reporter(
    cancel: Arc<AtomicBool>,
    show: fn(&Ui, f32, String),
) -> impl FnMut(&vault_core::Progress) -> bool {
    let mut last = Instant::now() - Duration::from_secs(1);
    move |p| {
        if last.elapsed() >= Duration::from_millis(100) {
            last = Instant::now();
            let (fraction, current) = (p.done as f32 / p.total.max(1) as f32, p.current.clone());
            post(move |ui| show(ui, fraction, current));
        }
        !cancel.load(Ordering::Relaxed)
    }
}

fn open_care(ui: &Rc<Ui>, path: PathBuf, backup: bool) {
    let d = &ui.care;
    if d.get_state() == CARE_RUNNING {
        present(ui, "care", d.window());
        return;
    }
    let entry = ui.app.entry(&path);
    let folder = entry.as_ref().and_then(|e| e.backup.clone());
    d.set_vault_name(entry.map(|e| e.name).unwrap_or_default().into());
    d.set_backup(backup);
    d.set_password("".into());
    d.set_error("".into());
    d.set_status("".into());
    d.set_progress(0.0);
    d.set_state(CARE_READY);
    set_backup_folder(d, &path, folder.as_deref());
    ui.state.borrow_mut().care_path = Some(path);
    present(ui, "care", d.window());
    d.invoke_focus_first();
}

fn on_same_drive(a: &Path, b: &Path) -> bool {
    let drive = |p: &Path| {
        p.components()
            .next()
            .map(|c| c.as_os_str().to_ascii_uppercase())
    };
    drive(a) == drive(b)
}

fn set_backup_folder(d: &CareDialog, vault: &Path, folder: Option<&Path>) {
    d.set_same_drive(folder.is_some_and(|f| on_same_drive(f, vault)));
    d.set_location(
        folder
            .map(|f| f.display().to_string())
            .unwrap_or_default()
            .into(),
    );
}

fn close_care(ui: &Ui) {
    if ui.care.get_state() != CARE_RUNNING {
        ui.care.set_password("".into());
        let _ = ui.care.hide();
    }
}

fn wire_care(ui: &Rc<Ui>) {
    ui.care.on_browse(|| {
        with_ui(|ui| {
            let Some(path) = ui.state.borrow().care_path.clone() else {
                return;
            };
            if let Some(picked) = rfd::FileDialog::new()
                .set_title("Choose where to keep the backup, best on another drive")
                .pick_folder()
            {
                set_backup_folder(&ui.care, &path, Some(&App::backup_folder(&path, &picked)));
            }
        });
    });
    ui.care.on_location_edited(|text| {
        with_ui(|ui| {
            if let Some(vault) = &ui.state.borrow().care_path {
                ui.care
                    .set_same_drive(on_same_drive(Path::new(text.trim()), vault));
            }
        });
    });
    ui.care.on_run(|password, location| {
        with_ui(|ui| {
            let d = &ui.care;
            let Some(path) = ui.state.borrow().care_path.clone() else {
                return;
            };
            let backup = d.get_backup();
            if backup && !Path::new(location.trim()).is_absolute() {
                d.set_error("Choose a folder for the backup, such as E:\\Vault backup.".into());
                return;
            }
            let password = Zeroizing::new(password.to_string());
            let dest = PathBuf::from(location.trim());
            let cancel = Arc::new(AtomicBool::new(false));
            ui.state.borrow_mut().care_cancel = cancel.clone();
            d.set_password("".into());
            d.set_error("".into());
            d.set_status("Unlocking…".into());
            d.set_progress(0.0);
            d.set_state(CARE_RUNNING);
            let app = ui.app.clone();
            spawn(move || {
                let on_progress = &mut reporter(cancel, |ui, fraction, current| {
                    ui.care.set_progress(fraction);
                    ui.care.set_status(format!("Reading {current}").into());
                });
                let result = if backup {
                    app.back_up(&path, password.as_bytes(), &dest, on_progress)
                        .map(|report| describe_backup(&report, &dest))
                } else {
                    app.check_vault(&path, password.as_bytes(), on_progress)
                        .map(|report| describe_check(&report))
                };
                post(move |ui| finish_care(ui, result));
            });
        });
    });
    ui.care.on_stop(|| {
        with_ui(|ui| {
            ui.state.borrow().care_cancel.store(true, Ordering::Relaxed);
            ui.care.set_status("Stopping…".into());
        });
    });
    ui.care.on_dismiss(|| {
        with_ui(|ui| close_care(ui));
    });
    ui.care.window().on_close_requested(|| {
        with_ui(|ui| {
            if ui.care.get_state() == CARE_RUNNING {
                return slint::CloseRequestResponse::KeepWindowShown;
            }
            close_care(ui);
            slint::CloseRequestResponse::HideWindow
        })
        .unwrap_or_default()
    });
}

fn finish_care(ui: &Rc<Ui>, result: Result<(String, bool), String>) {
    let d = &ui.care;
    match result {
        Ok((text, bad)) => {
            d.set_state(CARE_DONE);
            d.set_status(text.into());
            d.set_status_is_error(bad);
        }
        Err(e) => {
            d.set_state(CARE_READY);
            d.set_status("".into());
            d.set_error(e.into());
            d.invoke_focus_first();
        }
    }
    present(ui, "care", d.window());
}

fn count(n: u64, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// What to tell the user, and whether it is bad news.
fn describe_check(report: &CheckReport) -> (String, bool) {
    if report.cancelled {
        return ("Stopped before the end.".into(), false);
    }
    let mut text = String::new();
    for what in &report.repaired {
        text.push_str(&format!("Repaired: {what}.\n"));
    }
    if report.problems.is_empty() {
        text.push_str(&format!(
            "No problems found. Checked {}: everything can be read and is intact.",
            count(report.files, "file")
        ));
        return (text, false);
    }
    text.push_str(&format!(
        "{} found in {}. Restore what is damaged from a backup, if you have one.\n",
        count(report.problems.len() as u64, "problem"),
        count(report.files, "file"),
    ));
    append_problems(&mut text, &report.problems);
    (text, true)
}

fn describe_backup(report: &BackupReport, dest: &Path) -> (String, bool) {
    let check = &report.check;
    if check.cancelled {
        return (
            "Stopped before the end. Run the backup again to complete it.".into(),
            false,
        );
    }
    if report.kept_old_keys {
        let mut text = String::from(
            "The backup was not updated. The keys of the vault were replaced since the last backup, but the vault is damaged, so the backup keeps all its files and still opens with the old password.\n",
        );
        append_problems(&mut text, &check.problems);
        return (text, true);
    }
    let mut text = format!(
        "Backed up and verified in {}.\n{} copied, {} unchanged.",
        dest.display(),
        count(report.copied, "file"),
        report.unchanged,
    );
    if report.versioned > 0 {
        text.push_str(&format!(
            "\n{} replaced or deleted since the last backup {} kept as an earlier version, for {} days: see “Restore from backup…”.",
            count(report.versioned, "file"),
            if report.versioned == 1 { "is" } else { "are" },
            vault_core::KEEP_DAYS,
        ));
    }
    if !check.problems.is_empty() {
        text.push_str(&format!(
            "\n\nThe vault has {}. Damaged files were not copied; the backup keeps their last good copy, if it had one.\n",
            count(check.problems.len() as u64, "problem"),
        ));
        append_problems(&mut text, &check.problems);
    } else if report.kept > 0 {
        text.push_str(&format!(
            "\n\nMore than half of the files in the backup are no longer in the vault. In case that was a mistake, the backup still has them ({}). For a backup without them, choose a new folder.",
            count(report.kept, "stored file"),
        ));
    }
    (text, !check.problems.is_empty())
}

/// Lists the first problems.
fn append_problems(text: &mut String, problems: &[Problem]) {
    const SHOWN: usize = 50;
    for (i, problem) in problems.iter().enumerate() {
        let line = if problem.path.is_empty() {
            problem.what.clone()
        } else {
            format!("{}: {}", problem.path, problem.what)
        };
        if i < SHOWN {
            text.push_str(&format!("• {line}\n"));
        }
    }
    if problems.len() > SHOWN {
        text.push_str(&format!("…and {} more\n", problems.len() - SHOWN));
    }
}

// ---------------------------------------------------------------- replace keys

const KEYS_READY: i32 = 0;
const KEYS_RUNNING: i32 = 1;
const KEYS_DONE: i32 = 2;

const SAVE_NEW_KEY: &str = "The old recovery key no longer works. Save the new one, then tick “I saved my recovery key” and press Finish.\n\nWithout it, a forgotten password means losing your files.";

fn open_keys(ui: &Rc<Ui>, path: PathBuf) {
    let d = &ui.keys;
    if d.get_state() != KEYS_READY {
        present(ui, "keys", d.window());
        return;
    }
    let entry = ui.app.entry(&path);
    d.set_vault_name(entry.map(|e| e.name).unwrap_or_default().into());
    d.set_everything(false);
    d.set_error("".into());
    clear_keys_passwords(ui);
    ui.state.borrow_mut().keys_path = Some(path);
    present(ui, "keys", d.window());
    d.invoke_focus_first();
}

fn clear_keys_passwords(ui: &Ui) {
    let d = &ui.keys;
    d.set_current("".into());
    d.set_password("".into());
    d.set_confirm("".into());
}

fn wire_keys(ui: &Rc<Ui>) {
    ui.keys.on_run(|current, everything, password, confirm| {
        with_ui(|ui| {
            let d = &ui.keys;
            let Some(path) = ui.state.borrow().keys_path.clone() else {
                return;
            };
            let password = Zeroizing::new(password.to_string());
            if everything {
                if let Err(e) = check_new_password(&password, &confirm) {
                    d.set_error(e.into());
                    return;
                }
            }
            let current = Zeroizing::new(current.to_string());
            let cancel = Arc::new(AtomicBool::new(false));
            ui.state.borrow_mut().keys_cancel = cancel.clone();
            d.set_error("".into());
            d.set_status("Unlocking…".into());
            d.set_progress(0.0);
            d.set_state(KEYS_RUNNING);
            let app = ui.app.clone();
            spawn(move || {
                let result = if everything {
                    let on_progress = &mut reporter(cancel, |ui, fraction, current| {
                        let text = if current.is_empty() {
                            "Deleting the files with the old keys…".into()
                        } else {
                            format!("Encrypting {current}")
                        };
                        ui.keys.set_progress(fraction);
                        ui.keys.set_status(text.into());
                    });
                    app.replace_keys(&path, current.as_bytes(), password.as_bytes(), on_progress)
                } else {
                    app.replace_recovery_key(&path, current.as_bytes())
                        .map(|key| KeysReplaced {
                            recovery: Some(key),
                            ..KeysReplaced::default()
                        })
                };
                post(move |ui| finish_replacing(ui, result, everything));
            });
        });
    });
    ui.keys.on_stop(|| {
        with_ui(|ui| {
            ui.state.borrow().keys_cancel.store(true, Ordering::Relaxed);
            ui.keys.set_status("Stopping…".into());
        });
    });
    ui.keys.on_copy_key(|| {
        with_ui(|ui| {
            let d = &ui.keys;
            let text = ui.state.borrow().keys_text.clone();
            d.set_key_note(copy_recovery_key(hwnd(d.window()), &text).into());
        });
    });
    ui.keys.on_save_key(|| {
        with_ui(|ui| {
            let d = &ui.keys;
            let (path, text) = {
                let st = ui.state.borrow();
                (
                    st.keys_path.clone().unwrap_or_default(),
                    st.keys_text.clone(),
                )
            };
            if save_recovery_key(hwnd(d.window()), &d.get_vault_name(), &path, &text) {
                d.set_key_note("Saved.".into());
            }
        });
    });
    ui.keys.on_finish(|| {
        with_ui(|ui| close_keys(ui));
    });
    ui.keys.on_dismiss(|| {
        with_ui(|ui| close_keys(ui));
    });
    ui.keys.window().on_close_requested(|| {
        with_ui(|ui| {
            let d = &ui.keys;
            match d.get_state() {
                KEYS_RUNNING => return slint::CloseRequestResponse::KeepWindowShown,
                KEYS_DONE if !d.get_saved() => {
                    message_box(
                        hwnd(d.window()),
                        "Save your recovery key",
                        SAVE_NEW_KEY,
                        MB_OK | system::MB_ICONWARNING,
                    );
                    return slint::CloseRequestResponse::KeepWindowShown;
                }
                _ => close_keys(ui),
            }
            slint::CloseRequestResponse::HideWindow
        })
        .unwrap_or_default()
    });
}

fn finish_replacing(ui: &Rc<Ui>, result: Result<KeysReplaced, String>, everything: bool) {
    let d = &ui.keys;
    let error = match result {
        Ok(KeysReplaced {
            recovery: Some(key),
            leftovers,
            ..
        }) => {
            clear_keys_passwords(ui);
            let text = key.to_display_string();
            let (line_1, line_2) = key_lines(&text);
            d.set_key_line_1(line_1);
            d.set_key_line_2(line_2);
            d.set_key_note("".into());
            d.set_saved(false);
            let status = if !everything {
                "The old recovery key no longer opens this vault. Your password is unchanged."
            } else if leftovers {
                "Everything is encrypted with new keys, but some old files could not be deleted yet. File Locker tries again when you next unlock the vault. Then back up again."
            } else {
                "Everything is encrypted with new keys. Backups and other copies made before still open with the old password and recovery key: back up again, and delete copies you no longer need."
            };
            d.set_status(status.into());
            ui.state.borrow_mut().keys_text = text;
            d.set_state(KEYS_DONE);
            present(ui, "keys", d.window());
            return;
        }
        Ok(report) if report.cancelled => {
            "Stopped. The vault is as it was, with its old keys.".to_string()
        }
        Ok(report) => {
            let mut text = String::from(
                "The keys were not replaced, because the vault is damaged and what is damaged would be lost. Restore it from a backup or delete it, then try again.\n",
            );
            append_problems(&mut text, &report.problems);
            text
        }
        Err(e) => e,
    };
    d.set_state(KEYS_READY);
    d.set_error(error.into());
    present(ui, "keys", d.window());
    d.invoke_focus_first();
}

fn close_keys(ui: &Ui) {
    let d = &ui.keys;
    let _ = d.hide();
    clear_keys_passwords(ui);
    d.set_key_line_1("".into());
    d.set_key_line_2("".into());
    d.set_state(KEYS_READY);
    ui.state.borrow_mut().keys_text = Zeroizing::default();
}
