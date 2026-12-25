//! Locking with the user in the loop, shared by the tray and the windows.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::app::{App, LockResult};
use crate::system::{apps_using, message_box, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO};

/// [`lock_interactive`] on its own thread: waiting for open files to settle
/// takes up to two seconds, which would freeze the caller's windows. Runs
/// `then` if the vault ends up locked. With `back_up`, the vault is then
/// backed up if it is set up for automatic backups.
pub fn lock_in_background(
    app: Arc<App>,
    path: PathBuf,
    owner: isize,
    back_up: bool,
    then: impl FnOnce() + Send + 'static,
) {
    std::thread::spawn(move || {
        let locked = app.while_busy(&path, || lock_interactive(&app, &path, owner, back_up));
        if locked == Some(true) {
            then();
        }
    });
}

/// [`lock_all_interactive`] on its own thread, then `then` if everything is
/// locked. Does nothing while an earlier call is still at it.
pub fn lock_all_in_background(app: Arc<App>, owner: isize, then: impl FnOnce() + Send + 'static) {
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        let locked = lock_all_interactive(&app, owner);
        RUNNING.store(false, Ordering::SeqCst);
        if locked {
            then();
        }
    });
}

/// Locks a vault. If files on it are open, says which (and which apps hold
/// them) and asks first. Returns true if the vault ends up locked.
fn lock_interactive(app: &App, path: &Path, owner: isize, back_up: bool) -> bool {
    match app.lock(path, false, back_up) {
        LockResult::Locked | LockResult::NotUnlocked => true,
        LockResult::FilesOpen(files) => {
            if confirm_open_files(&files, owner) {
                app.lock(path, true, back_up);
                true
            } else {
                false
            }
        }
    }
}

/// Locks every vault, asking first if files are open. Returns true if all
/// vaults end up locked.
fn lock_all_interactive(app: &App, owner: isize) -> bool {
    match app.lock_all(false, true) {
        Ok(_) => true,
        Err(files) => {
            if confirm_open_files(&files, owner) {
                let _ = app.lock_all(true, true);
                true
            } else {
                false
            }
        }
    }
}

fn confirm_open_files(files: &[String], owner: isize) -> bool {
    const SHOWN: usize = 8;
    let mut text = String::from("These files are still open:\n\n");
    for file in files.iter().take(SHOWN) {
        text.push_str(&format!("    {file}\n"));
    }
    if files.len() > SHOWN {
        text.push_str(&format!("    …and {} more\n", files.len() - SHOWN));
    }
    let apps = apps_using(files);
    if apps.is_empty() {
        text.push_str("\nNo program could be named; Windows may still be finishing with them. Waiting a few seconds and trying again usually helps.\n");
    } else {
        text.push_str(&format!("\nThey are used by: {}.\n", apps.join(", ")));
    }
    text.push_str(
        "\nSave your work and close them first. If you lock now, unsaved changes in those apps may be lost.\n\nLock anyway?",
    );
    message_box(
        owner,
        "Files are still open",
        &text,
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
    ) == IDYES
}
