//! The controller: known vaults, unlocked drives, and every action the
//! windows, the tray and the auto-lock triggers share. No UI code here.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flk_mount::{MountError, MountedVault};
use vault_core::{
    BackupReport, CheckReport, Error, KdfParams, KeysReplaced, OnProgress, RecoveryKey, Vault,
};

use crate::settings::{Settings, VaultEntry};

/// Created in every vault so it can be unlocked by double-clicking in Explorer.
pub const MARKER_FILE: &str = "Unlock vault.flkvault";
pub const MARKER_EXTENSION: &str = "flkvault";
pub const MIN_PASSWORD_CHARS: usize = 8;
/// After this many days without a new backup, File Locker mentions it.
const BACKUP_DUE_DAYS: u64 = 30;
/// How long unlocking should take on the machine that creates the vault.

#[derive(Clone, Debug, PartialEq)]
pub struct VaultView {
    pub name: String,
    pub path: PathBuf,
    pub unlocked: bool,
    pub drive: String,
    pub busy: bool,
    /// Like "Backed up 3 days ago".
    pub backup: String,
}

#[derive(Debug, PartialEq)]
pub enum LockResult {
    Locked,
    NotUnlocked,
    /// Not locked: these files on the drive are open.
    FilesOpen(Vec<String>),
}

/// Tells the user something: title, text.
pub type OnNotice = Box<dyn Fn(&str, &str) + Send + Sync>;

struct Unlocked {
    mount: MountedVault,
    drive: String,
    root: PathBuf,
    name: String,
    keys_in_doubt: bool,
}

pub struct App {
    data_dir: PathBuf,
    settings: Mutex<Settings>,
    unlocked: Mutex<HashMap<String, Unlocked>>,
    busy: Mutex<HashSet<String>>,
    /// Counts "lock everything" events, so that an unlock already under way
    /// when one happens does not leave a vault open behind the lock screen.
    lock_epoch: AtomicU64,
    /// A "Move into vault" is running; idle auto-lock waits for it.
    moving: AtomicBool,
    /// Automatic backups running, by vault key. Each removes itself when
    /// done. Such a vault counts as busy. `None` while one is being started.
    backing_up: Mutex<HashMap<String, Option<JoinHandle<()>>>>,
    /// Raised to stop the automatic backups running now.
    backup_epoch: AtomicU64,
    on_change: Box<dyn Fn() + Send + Sync>,
    /// Tells the user something happened (a tray notification): title, text.
    on_notice: Mutex<Option<OnNotice>>,
    me: Weak<App>,
}

/// Case-insensitive key for a vault folder, as Windows compares paths.
fn key(path: &Path) -> String {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    absolute
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_lowercase()
}

/// Whether one path is the other, or lies inside it.
pub fn overlaps(a: &Path, b: &Path) -> bool {
    let (a, b) = (key(a), key(b));
    Path::new(&a).starts_with(&b) || Path::new(&b).starts_with(&a)
}

impl App {
    pub fn new(data_dir: PathBuf, on_change: Box<dyn Fn() + Send + Sync>) -> Arc<Self> {
        let settings = Settings::load_from(&data_dir);
        Arc::new_cyclic(|me| Self {
            data_dir,
            settings: Mutex::new(settings),
            unlocked: Mutex::new(HashMap::new()),
            busy: Mutex::new(HashSet::new()),
            lock_epoch: AtomicU64::new(0),
            moving: AtomicBool::new(false),
            backing_up: Mutex::new(HashMap::new()),
            backup_epoch: AtomicU64::new(0),
            on_change,
            on_notice: Mutex::new(None),
            me: me.clone(),
        })
    }

    /// Where the results of work in the background are reported.
    pub fn set_on_notice(&self, notice: OnNotice) {
        *self.on_notice.lock().unwrap() = Some(notice);
    }

    fn notice(&self, title: &str, text: &str) {
        if let Some(notice) = &*self.on_notice.lock().unwrap() {
            notice(title, text);
        }
    }

    fn changed(&self) {
        (self.on_change)();
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }

    pub fn update_settings(&self, change: impl FnOnce(&mut Settings)) -> Result<(), String> {
        let snapshot = {
            let mut settings = self.settings.lock().unwrap();
            change(&mut settings);
            settings.clone()
        };
        snapshot
            .save_to(&self.data_dir)
            .map_err(|e| format!("Could not save settings: {e}"))
    }

    /// Known vaults, in the order they were added.
    pub fn vaults(&self) -> Vec<VaultView> {
        let entries = self.settings.lock().unwrap().vaults.clone();
        let unlocked = self.unlocked.lock().unwrap();
        let busy = self.busy.lock().unwrap();
        let backing_up = self.backing_up.lock().unwrap();
        entries
            .into_iter()
            .map(|e| {
                let k = key(&e.path);
                let drive = unlocked.get(&k).map(|u| u.drive.clone());
                VaultView {
                    name: e.name,
                    unlocked: drive.is_some(),
                    drive: drive.unwrap_or_default(),
                    busy: busy.contains(&k) || backing_up.contains_key(&k),
                    backup: if backing_up.contains_key(&k) {
                        "Backing up…".into()
                    } else if e.backup_has_old_keys {
                        "The backup still has the old keys. Back up again".into()
                    } else {
                        backup_age(e.backed_up, now())
                    },
                    path: e.path,
                }
            })
            .collect()
    }

    pub fn entry(&self, path: &Path) -> Option<VaultEntry> {
        let k = key(path);
        self.settings
            .lock()
            .unwrap()
            .vaults
            .iter()
            .find(|e| key(&e.path) == k)
            .cloned()
    }

    /// The vault folder for a path from Explorer: the folder itself, or the
    /// folder holding a `.flkvault` file.
    pub fn vault_root(path: &Path) -> PathBuf {
        let is_marker = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case(MARKER_EXTENSION));
        let path = if is_marker {
            path.parent().unwrap_or(path)
        } else {
            path
        };
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
    }

    /// Adds an existing vault to the list (no-op if already listed).
    pub fn add_vault(&self, path: &Path) -> Result<VaultEntry, String> {
        let root = Self::vault_root(path);
        if let Some(entry) = self.entry(&root) {
            return Ok(entry);
        }
        Vault::check(&root).map_err(|e| friendly(&e))?;
        write_marker(&root);
        let entry = VaultEntry {
            name: root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| root.display().to_string()),
            path: root,
            drive: None,
            backup: None,
            backed_up: None,
            backup_has_old_keys: false,
            recovery_tested: None,
        };
        self.update_settings(|s| s.vaults.push(entry.clone()))?;
        self.changed();
        Ok(entry)
    }

    /// Removes a vault from the list. Its folder and files are untouched.
    pub fn remove_vault(&self, path: &Path) -> Result<(), String> {
        if self.drive(path).is_some() {
            return Err("Lock the vault before removing it from the list.".into());
        }
        let k = key(path);
        self.update_settings(|s| s.vaults.retain(|e| key(&e.path) != k))?;
        self.changed();
        Ok(())
    }

    pub fn drive(&self, path: &Path) -> Option<String> {
        self.unlocked
            .lock()
            .unwrap()
            .get(&key(path))
            .map(|u| u.drive.clone())
    }

    pub fn any_unlocked(&self) -> bool {
        !self.unlocked.lock().unwrap().is_empty()
    }

    /// `(name, drive)` of every unlocked vault.
    pub fn unlocked_drives(&self) -> Vec<(String, String)> {
        let mut list: Vec<_> = self
            .unlocked
            .lock()
            .unwrap()
            .values()
            .map(|u| (u.name.clone(), u.drive.clone()))
            .collect();
        list.sort();
        list
    }

    pub fn moving(&self) -> bool {
        self.moving.load(Ordering::SeqCst)
    }

    pub fn set_moving(&self, moving: bool) {
        self.moving.store(moving, Ordering::SeqCst);
    }

    /// Runs `work` with the vault marked busy. Returns `None` without running
    /// it if something else is already working on the vault.
    pub fn while_busy<R>(&self, path: &Path, work: impl FnOnce() -> R) -> Option<R> {
        if !self.set_busy(path, true) {
            return None;
        }
        let result = work();
        self.set_busy(path, false);
        Some(result)
    }

    fn set_busy(&self, path: &Path, busy: bool) -> bool {
        let k = key(path);
        let changed = {
            let mut set = self.busy.lock().unwrap();
            if busy && self.backing_up.lock().unwrap().contains_key(&k) {
                false
            } else if busy {
                set.insert(k)
            } else {
                set.remove(&k)
            }
        };
        if changed {
            self.changed();
        }
        changed
    }

    /// Unlocks with a password and mounts the vault. Returns the drive, like
    /// `"V:"`. Slow by design (about a second): call it off the UI thread.
    /// Setting `cancel` meanwhile keeps the vault locked.
    pub fn unlock(
        &self,
        path: &Path,
        password: &[u8],
        cancel: &AtomicBool,
    ) -> Result<String, String> {
        if let Some(drive) = self.drive(path) {
            return Ok(drive);
        }
        let epoch = self.lock_epoch();
        self.while_busy(path, || {
            let vault = Vault::unlock(path, password).map_err(|e| friendly(&e))?;
            if cancel.load(Ordering::SeqCst) {
                return Err("Unlocking was cancelled.".into());
            }
            self.mount_vault(path, vault, epoch)
        })
        .unwrap_or_else(|| {
            Err("File Locker is still working on this vault. Try again in a moment.".into())
        })
    }

    /// Whether an unlocked vault's password or recovery key may be damaged.
    pub fn keys_in_doubt(&self, path: &Path) -> bool {
        let unlocked = self.unlocked.lock().unwrap();
        unlocked.get(&key(path)).is_some_and(|u| u.keys_in_doubt)
    }

    /// Opens the backup `folder` of the vault at `path`, or an earlier version
    /// in it, as a read-only drive. Returns the drive. It is locked like any
    /// vault, including by "lock all" and the automatic locks.
    pub fn open_backup(
        &self,
        path: &Path,
        folder: &Path,
        password: &[u8],
    ) -> Result<String, String> {
        if let Some(drive) = self.drive(folder) {
            return Ok(drive);
        }
        if !flk_mount::winfsp_available() {
            return Err(WINFSP_MISSING.into());
        }
        let epoch = self.lock_epoch();
        let backup = Vault::open_backup(folder, password).map_err(|e| match e {
            Error::WrongPassword => "That password does not open this backup. If you changed the password or replaced the keys after it was made, try the password you had then.".to_string(),
            Error::NotAVault(_) => format!("No backup was found in “{}”.", folder.display()),
            e => friendly(&e),
        })?;
        let mount = flk_mount::mount_on_free_letter(backup, None).map_err(|e| match e {
            MountError::WinFspMissing => WINFSP_MISSING.to_string(),
            MountError::Failed(why) => {
                format!("The backup could not be opened as a drive ({why}).")
            }
        })?;
        let drive = mount.mount_point().to_string();
        let name = self.entry(path).map_or_else(|| "Vault".into(), |e| e.name);
        {
            let mut unlocked = self.unlocked.lock().unwrap();
            if self.lock_epoch() != epoch {
                drop(unlocked);
                drop(mount);
                return Err(LOCKED_MEANWHILE.into());
            }
            unlocked.insert(
                key(folder),
                Unlocked {
                    mount,
                    drive: drive.clone(),
                    root: folder.to_path_buf(),
                    name: format!("{name} (backup)"),
                    keys_in_doubt: false,
                },
            );
        }
        log::info!(
            "opened the backup {} read-only at {drive}",
            folder.display()
        );
        self.changed();
        Ok(drive)
    }

    /// Pass this to [`mount_vault`](Self::mount_vault), read before the slow
    /// work that leads up to it.
    pub fn lock_epoch(&self) -> u64 {
        self.lock_epoch.load(Ordering::SeqCst)
    }

    /// Mounts a vault that is already unlocked (after creating or recovering
    /// it), unless everything was locked since `epoch`.
    pub fn mount_vault(&self, path: &Path, vault: Vault, epoch: u64) -> Result<String, String> {
        if let Some(drive) = self.drive(path) {
            return Ok(drive);
        }
        if self.lock_epoch() != epoch {
            return Err(LOCKED_MEANWHILE.into());
        }
        if !flk_mount::winfsp_available() {
            return Err(WINFSP_MISSING.into());
        }
        let entry = match self.entry(path) {
            Some(entry) => entry,
            None => self.add_vault(path)?,
        };
        let keys_in_doubt = vault.keys_in_doubt();
        if keys_in_doubt {
            log::warn!("the two copies of vault.json differ in {}", path.display());
        }
        let mount = flk_mount::mount_on_free_letter(vault, entry.drive.as_deref()).map_err(
            |e| match e {
                MountError::WinFspMissing => WINFSP_MISSING.to_string(),
                MountError::Failed(why) => {
                    format!("The vault could not be opened as a drive ({why}).")
                }
            },
        )?;
        let drive = mount.mount_point().to_string();
        {
            // `lock_all` raises the epoch before it takes this lock, so it
            // either is seen here or finds the vault in the map.
            let mut unlocked = self.unlocked.lock().unwrap();
            if self.lock_epoch() != epoch {
                drop(unlocked);
                drop(mount);
                return Err(LOCKED_MEANWHILE.into());
            }
            unlocked.insert(
                key(path),
                Unlocked {
                    mount,
                    drive: drive.clone(),
                    root: entry.path.clone(),
                    name: entry.name.clone(),
                    keys_in_doubt,
                },
            );
        }
        let k = key(path);
        let remembered = drive.clone();
        if let Err(e) = self.update_settings(|s| {
            if let Some(e) = s.vaults.iter_mut().find(|e| key(&e.path) == k) {
                e.drive = Some(remembered);
            }
        }) {
            log::warn!("{e}");
        }
        log::info!("unlocked {} at {drive}", entry.path.display());
        self.changed();
        Ok(drive)
    }

    /// Locks one vault. Without `force`, refuses while files are open. With
    /// `back_up`, then backs it up automatically if it is set up for that
    /// (see [`Self::release`]).
    pub fn lock(&self, path: &Path, force: bool, back_up: bool) -> LockResult {
        let k = key(path);
        if !force {
            let open =
                self.settled_open_files(|unlocked| unlocked.get(&k).map(|u| u.mount.open_files()));
            match open {
                None => return LockResult::NotUnlocked,
                Some(open) if !open.is_empty() => return LockResult::FilesOpen(open),
                Some(_) => {}
            }
        }
        let removed = self.unlocked.lock().unwrap().remove(&k);
        if removed.is_none() {
            return LockResult::NotUnlocked;
        }
        if let Some(u) = removed {
            log::info!("locked {}", u.root.display());
            self.release(vec![u], back_up);
        }
        self.changed();
        LockResult::Locked
    }

    /// Open files, re-checked for up to two seconds: antivirus scanners and
    /// the search indexer briefly open files right after they are written,
    /// and those handles should not count as "in use".
    fn settled_open_files(
        &self,
        query: impl Fn(&HashMap<String, Unlocked>) -> Option<Vec<String>>,
    ) -> Option<Vec<String>> {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let open = query(&self.unlocked.lock().unwrap())?;
            if open.is_empty() || std::time::Instant::now() >= deadline {
                return Some(open);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Locks every vault. Without `force`, locks nothing and returns the open
    /// files if any. On success returns the names of the vaults locked. With
    /// `back_up`, then backs up those set up for it (see [`Self::release`]).
    pub fn lock_all(&self, force: bool, back_up: bool) -> Result<Vec<String>, Vec<String>> {
        if !force {
            let open = self.settled_open_files(|unlocked| {
                Some(
                    unlocked
                        .values()
                        .flat_map(|u| u.mount.open_files())
                        .collect(),
                )
            });
            if let Some(open) = open.filter(|o| !o.is_empty()) {
                return Err(open);
            }
        }
        self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        let removed: Vec<Unlocked> = self
            .unlocked
            .lock()
            .unwrap()
            .drain()
            .map(|(_, u)| u)
            .collect();
        let names: Vec<String> = removed.iter().map(|u| u.name.clone()).collect();
        self.release(removed, back_up);
        if !names.is_empty() {
            log::info!("locked all: {names:?}");
            self.changed();
        }
        Ok(names)
    }

    /// Locks vaults whose folder has disappeared (USB stick pulled, network
    /// share gone). Returns their names.
    pub fn lock_missing(&self) -> Vec<String> {
        let removed: Vec<Unlocked> = {
            let mut unlocked = self.unlocked.lock().unwrap();
            let gone: Vec<String> = unlocked
                .iter()
                .filter(|(_, u)| !u.root.join("vault.json").exists())
                .map(|(k, _)| k.clone())
                .collect();
            gone.iter().filter_map(|k| unlocked.remove(k)).collect()
        };
        let names: Vec<String> = removed.iter().map(|u| u.name.clone()).collect();
        drop(removed);
        if !names.is_empty() {
            log::warn!("locked vaults whose folder disappeared: {names:?}");
            self.changed();
        }
        names
    }

    /// Drops vaults just taken off the list of unlocked ones, which removes
    /// their drives. With `back_up`, a vault that has automatic backups on and
    /// its last backup folder at hand (the backup drive is connected) is then
    /// backed up there in the background, with the keys it was unlocked with:
    /// no password is needed. The keys are zeroized when that is done. The
    /// vault stays busy meanwhile, so it cannot be unlocked or changed.
    fn release(&self, removed: Vec<Unlocked>, back_up: bool) {
        for u in removed {
            let dest = back_up.then(|| self.auto_backup_folder(&u.root)).flatten();
            let Some(dest) = dest else {
                drop(u); // unmounts, then zeroizes the keys
                continue;
            };
            let k = key(&u.root);
            // Busy before the drive goes, so that no unlock slips in between.
            if self
                .backing_up
                .lock()
                .unwrap()
                .insert(k.clone(), None)
                .is_some()
            {
                // Cannot happen: the vault was unlocked until now.
                continue;
            }
            let Some(vault) = u.mount.unmount_keeping_vault() else {
                self.backing_up.lock().unwrap().remove(&k);
                continue;
            };
            let (root, name, me) = (u.root, u.name, self.me.clone());
            let epoch = self.backup_epoch.load(Ordering::SeqCst);
            // Held until the worker is listed, which it waits for to unlist itself.
            let mut running = self.backing_up.lock().unwrap();
            let worker = std::thread::spawn(move || {
                if let Some(app) = me.upgrade() {
                    app.auto_back_up(vault, &root, &name, &dest, epoch);
                    app.backing_up.lock().unwrap().remove(&key(&root));
                    app.changed();
                }
            });
            running.insert(k, Some(worker));
        }
    }

    /// Where `root` is backed up automatically, if it is now.
    fn auto_backup_folder(&self, root: &Path) -> Option<PathBuf> {
        if !self.settings().auto_backup {
            return None;
        }
        let dest = self.entry(root)?.backup?;
        // Not connected, or not (any more) a backup.
        dest.join("backup.json").is_file().then_some(dest)
    }

    fn auto_back_up(&self, vault: Vault, root: &Path, name: &str, dest: &Path, epoch: u64) {
        if vault.is_read_only() {
            return;
        }
        let mut go = |_: &vault_core::Progress| self.backup_epoch.load(Ordering::SeqCst) == epoch;
        let result = vault.back_up(dest, &mut go).map_err(backup_error);
        drop(vault); // zeroizes the keys
        let result = result.and_then(|report| {
            log::info!(
                "backed up {} to {} on locking: {report:?}",
                root.display(),
                dest.display()
            );
            self.record_backup(root, dest, &report)?;
            Ok(report)
        });
        let place = dest.display();
        match result {
            Ok(r) if r.check.cancelled => {
                log::info!("automatic backup of {} stopped", root.display());
            }
            Ok(r) if r.kept_old_keys || !r.check.problems.is_empty() => self.notice(
                "Backup needs attention",
                &format!(
                    "“{name}” was backed up to {place}, but {} of its files are damaged and were not copied. Open File Locker and choose “Check vault” in the vault's ••• menu.",
                    r.check.problems.len()
                ),
            ),
            Ok(_) => self.notice("Backed up", &format!("“{name}” was backed up to {place}.")),
            Err(e) => {
                log::warn!("automatic backup of {} failed: {e}", root.display());
                self.notice(
                    "Backup failed",
                    &format!("“{name}” was not backed up to {place}. {e}"),
                );
            }
        }
    }

    /// Stops the automatic backups running now (the PC is going to sleep or
    /// shutting down) and waits until they have. What they copied stays; the
    /// next backup finishes the job.
    pub fn stop_backups(&self) {
        self.backup_epoch.fetch_add(1, Ordering::SeqCst);
        self.wait_for_backups();
    }

    /// Waits until the automatic backups running now are done.
    pub fn wait_for_backups(&self) {
        // Each stays listed (so busy) until it is done.
        let running: Vec<JoinHandle<()>> = self
            .backing_up
            .lock()
            .unwrap()
            .values_mut()
            .filter_map(Option::take)
            .collect();
        for worker in running {
            let _ = worker.join();
        }
    }

    /// Whether an automatic backup is running.
    pub fn backing_up(&self) -> bool {
        !self.backing_up.lock().unwrap().is_empty()
    }

    /// Creates a vault folder `parent\name`, adds it to the list, and returns
    /// it unlocked with its recovery key. Slow (calibrates the password hash).
    pub fn create_vault(
        &self,
        parent: &Path,
        name: &str,
        password: &[u8],
    ) -> Result<(PathBuf, Vault, RecoveryKey), String> {
        let name = name.trim();
        check_vault_name(name)?;
        if parent.as_os_str().is_empty() || !parent.is_dir() {
            return Err("Choose a location that exists.".into());
        }
        let root = std::path::absolute(parent.join(name)).map_err(|e| e.to_string())?;
        if root.exists()
            && fs::read_dir(&root)
                .map(|mut d| d.next().is_some())
                .unwrap_or(true)
        {
            return Err(format!(
                "“{}” already exists and is not empty. Choose another name or location.",
                root.display()
            ));
        }
        let kdf = KdfParams::DEFAULT
            .calibrate(KdfParams::TARGET)
            .map_err(|e| friendly(&e))?;
        let (vault, recovery) = Vault::create(&root, password, kdf).map_err(|e| friendly(&e))?;
        log::info!("created vault {}", root.display());
        self.add_vault(&root)?;
        Ok((root, vault, recovery))
    }

    /// Unlocks the vault without mounting it, and runs `work` on it while
    /// nothing else can.
    fn with_locked_vault<R>(
        &self,
        path: &Path,
        password: &[u8],
        work: impl FnOnce(&mut Vault) -> Result<R, String>,
    ) -> Result<R, String> {
        self.while_busy(path, || {
            if self.drive(path).is_some() {
                return Err("Lock the vault first.".into());
            }
            work(&mut Vault::unlock(path, password).map_err(|e| friendly(&e))?)
        })
        .unwrap_or_else(|| {
            Err("File Locker is still working on this vault. Try again in a moment.".into())
        })
    }

    /// Reads everything in a locked vault and reports any damage.
    pub fn check_vault(
        &self,
        path: &Path,
        password: &[u8],
        on_progress: OnProgress,
    ) -> Result<CheckReport, String> {
        let report = self.with_locked_vault(path, password, |vault| {
            vault.check_contents(on_progress).map_err(|e| friendly(&e))
        })?;
        log::info!(
            "checked {}: {} files, {} problems",
            path.display(),
            report.files,
            report.problems.len()
        );
        Ok(report)
    }

    /// Where a backup goes if the user picks the folder `picked`: into a folder
    /// of its own there, unless `picked` is already a backup.
    pub fn backup_folder(path: &Path, picked: &Path) -> PathBuf {
        if picked.join("backup.json").exists() {
            return picked.to_path_buf();
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        picked.join(format!("{name} backup"))
    }

    /// Copies a locked vault to the folder `dest` and verifies the copy.
    pub fn back_up(
        &self,
        path: &Path,
        password: &[u8],
        dest: &Path,
        on_progress: OnProgress,
    ) -> Result<BackupReport, String> {
        let report = self.with_locked_vault(path, password, |vault| {
            vault.back_up(dest, on_progress).map_err(backup_error)
        })?;
        log::info!(
            "backed up {} to {}: {report:?}",
            path.display(),
            dest.display()
        );
        self.record_backup(path, dest, &report)?;
        Ok(report)
    }

    /// Remembers a finished backup of `path` in `dest`.
    fn record_backup(&self, path: &Path, dest: &Path, report: &BackupReport) -> Result<(), String> {
        if report.check.cancelled || report.kept_old_keys {
            return Ok(());
        }
        write_marker(dest);
        let k = key(path);
        self.update_settings(|s| {
            if let Some(e) = s.vaults.iter_mut().find(|e| key(&e.path) == k) {
                e.backup = Some(dest.to_path_buf());
                e.backed_up = Some(now());
                e.backup_has_old_keys = false;
            }
        })?;
        self.changed();
        Ok(())
    }

    /// Makes a new recovery key for a locked vault. The old one stops working.
    pub fn replace_recovery_key(
        &self,
        path: &Path,
        password: &[u8],
    ) -> Result<RecoveryKey, String> {
        let key = self.with_locked_vault(path, password, |vault| {
            vault.replace_recovery_key().map_err(|e| friendly(&e))
        })?;
        log::info!("replaced the recovery key of {}", path.display());
        self.set_recovery_tested(path, None);
        Ok(key)
    }

    /// Encrypts a locked vault anew, with new keys and a new password.
    pub fn replace_keys(
        &self,
        path: &Path,
        password: &[u8],
        new_password: &[u8],
        on_progress: OnProgress,
    ) -> Result<KeysReplaced, String> {
        let report = self.with_locked_vault(path, password, |vault| {
            vault
                .replace_keys(new_password, on_progress)
                .map_err(|e| match e {
                    Error::Io(e) => {
                        format!("The keys were not replaced, and the vault is as it was: {e}.")
                    }
                    other => friendly(&other),
                })
        })?;
        log::info!(
            "replacing the keys of {}: done {}, {} files, {} problems, stopped {}, leftovers {}",
            path.display(),
            report.recovery.is_some(),
            report.files,
            report.problems.len(),
            report.cancelled,
            report.leftovers
        );
        if report.recovery.is_some() {
            let k = key(path);
            // The user must get to see the new recovery key, whatever happens here.
            if let Err(e) = self.update_settings(|s| {
                if let Some(e) = s.vaults.iter_mut().find(|e| key(&e.path) == k) {
                    e.backup_has_old_keys = e.backed_up.is_some();
                    e.recovery_tested = None;
                }
            }) {
                log::warn!("{e}");
            }
            self.changed();
        }
        Ok(report)
    }

    /// Vaults that were backed up once, but not lately.
    pub fn backups_due(&self) -> Vec<String> {
        let oldest = now().saturating_sub(BACKUP_DUE_DAYS * DAY);
        self.settings()
            .vaults
            .into_iter()
            .filter(|e| e.backed_up.is_some_and(|t| t < oldest))
            .map(|e| e.name)
            .collect()
    }

    pub fn change_password(&self, path: &Path, current: &[u8], new: &[u8]) -> Result<(), String> {
        self.while_busy(path, || {
            let mut vault = Vault::unlock(path, current).map_err(|e| friendly(&e))?;
            vault.change_password(new).map_err(|e| friendly(&e))?;
            log::info!("changed password of {}", path.display());
            Ok(())
        })
        .unwrap_or_else(|| {
            Err("File Locker is still working on this vault. Try again in a moment.".into())
        })
    }

    /// Opens a vault with its recovery key and sets a new password. Returns
    /// the unlocked vault, ready to mount.
    pub fn recover(&self, path: &Path, recovery_key: &str, new: &[u8]) -> Result<Vault, String> {
        let key = RecoveryKey::parse(recovery_key).map_err(|e| friendly(&e))?;
        let mut vault = Vault::unlock_with_recovery_key(path, &key).map_err(|e| friendly(&e))?;
        vault.change_password(new).map_err(|e| friendly(&e))?;
        log::info!("reset password of {} with its recovery key", path.display());
        self.set_recovery_tested(path, Some(now()));
        Ok(vault)
    }

    /// Checks that a recovery key opens a vault, locked or not, without
    /// changing anything in it, and remembers when it did.
    pub fn test_recovery_key(&self, path: &Path, recovery_key: &str) -> Result<(), String> {
        let key = RecoveryKey::parse(recovery_key).map_err(|e| friendly(&e))?;
        let result = self
            .while_busy(path, || Vault::check_recovery_key(path, &key))
            .ok_or_else(|| {
                String::from("File Locker is still working on this vault. Try again in a moment.")
            })?;
        match result {
            Ok(()) => {
                log::info!("tested the recovery key of {}: it works", path.display());
                self.set_recovery_tested(path, Some(now()));
                Ok(())
            }
            Err(Error::WrongRecoveryKey) => {
                log::info!(
                    "tested a recovery key that does not open {}",
                    path.display()
                );
                Err(WRONG_RECOVERY_KEY.into())
            }
            Err(e) => Err(friendly(&e)),
        }
    }

    /// When the recovery key of a vault last proved to work, if it did since
    /// it was made.
    pub fn recovery_tested(&self, path: &Path) -> Option<u64> {
        let k = key(path);
        let settings = self.settings();
        let entry = settings.vaults.iter().find(|e| key(&e.path) == k)?;
        entry.recovery_tested
    }

    fn set_recovery_tested(&self, path: &Path, when: Option<u64>) {
        let k = key(path);
        if let Err(e) = self.update_settings(|s| {
            if let Some(e) = s.vaults.iter_mut().find(|e| key(&e.path) == k) {
                e.recovery_tested = when;
            }
        }) {
            log::warn!("{e}");
        }
    }
}

const WRONG_RECOVERY_KEY: &str = "This is not the recovery key of this vault. Check that it is the one saved for this vault: after “Replace keys…”, only the newest recovery key works.";

pub const WINFSP_MISSING: &str =
    "WinFsp, which File Locker needs to open vaults as drives, is not installed. Reinstall File Locker to add it.";

const DAY: u64 = 24 * 60 * 60;

fn backup_error(e: Error) -> String {
    match e {
        Error::AlreadyExists(folder) => format!(
            "“{folder}” already exists and is not a backup made by File Locker. Choose another place."
        ),
        Error::NotAllowed(what) => format!("File Locker cannot {what}. Choose another place."),
        Error::Io(e) => format!("The backup did not finish: {e}. Run it again to complete it."),
        other => friendly(&other),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn backup_age(backed_up: Option<u64>, now: u64) -> String {
    match backed_up.map(|t| now.saturating_sub(t) / DAY) {
        None => "No backup yet".into(),
        Some(0) => "Backed up in the last 24 hours".into(),
        Some(1) => "Backed up 1 day ago".into(),
        Some(days) => format!("Backed up {days} days ago"),
    }
}

const LOCKED_MEANWHILE: &str =
    "All vaults were locked while this one was being unlocked. Enter the password again.";

/// Checks a new password and its confirmation.
pub fn check_new_password(password: &str, confirm: &str) -> Result<(), String> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!(
            "Use at least {MIN_PASSWORD_CHARS} characters for the password."
        ));
    }
    if password != confirm {
        return Err("The two passwords do not match.".into());
    }
    Ok(())
}

/// `(level 1..=4, label)` for a password strength meter.
pub fn password_strength(password: &str) -> (i32, &'static str) {
    let len = password.chars().count();
    if len == 0 {
        return (0, "");
    }
    if len < MIN_PASSWORD_CHARS {
        return (1, "Too short");
    }
    let classes = [
        password.chars().any(|c| c.is_lowercase()),
        password.chars().any(|c| c.is_uppercase()),
        password.chars().any(|c| c.is_ascii_digit()),
        password.chars().any(|c| !c.is_alphanumeric()),
    ]
    .iter()
    .filter(|&&b| b)
    .count();
    let score = (len >= 12) as usize + (len >= 16) as usize + (classes >= 3) as usize;
    match score {
        0 => (1, "Weak"),
        1 => (2, "Fair"),
        2 => (3, "Good"),
        _ => (4, "Strong"),
    }
}

fn check_vault_name(name: &str) -> Result<(), String> {
    const RESERVED: [&str; 4] = ["con", "prn", "aux", "nul"];
    if name.is_empty() {
        return Err("Give the vault a name.".into());
    }
    if name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
        || name.ends_with('.')
        || RESERVED.contains(&name.to_lowercase().as_str())
    {
        return Err("A vault name cannot contain \\ / : * ? \" < > | or end with a dot.".into());
    }
    Ok(())
}

/// Writes the double-click-to-unlock file. Best effort: a read-only vault
/// still works without it.
pub fn write_marker(root: &Path) {
    let path = root.join(MARKER_FILE);
    if path.exists() {
        return;
    }
    let text = "This folder is a File Locker vault. Its files are encrypted.\r\n\
                Double-click this file to unlock the vault.\r\n";
    if let Err(e) = fs::write(&path, text) {
        log::warn!("could not write {}: {e}", path.display());
    }
}

/// A sentence a person can act on, for any vault error.
pub fn friendly(error: &Error) -> String {
    match error {
        Error::WrongPassword => "That password is not correct.".into(),
        Error::WrongRecoveryKey => "That recovery key does not belong to this vault.".into(),
        Error::InvalidRecoveryKey(why) => format!("That is not a valid recovery key: {why}."),
        Error::InUse => "The vault is in use by another window or program. Lock it there, then try again.".into(),
        Error::NotAVault(path) if !path.exists() => format!(
            "The vault folder “{}” was not found. If it is on a USB stick or another drive, connect it and try again. If you moved it, remove it from the list and use “Add existing”.",
            path.display()
        ),
        Error::NotAVault(path) => format!("“{}” is not a File Locker vault.", path.display()),
        Error::UnsupportedVersion(_) => {
            "This vault was made by a newer version of File Locker. Update File Locker to open it."
                .into()
        }
        Error::InvalidKdf(_) => "The vault's password settings are damaged. Restore the vault from a backup.".into(),
        Error::Corrupt(_) | Error::Integrity(_) => format!("The vault is damaged: {error}."),
        Error::Io(e) if e.kind() == std::io::ErrorKind::OutOfMemory => {
            "There is not enough free memory to open the vault. Close other programs and try again."
                .into()
        }
        Error::Io(e) => format!("The vault folder could not be read or written: {e}."),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(dir: &Path) -> Arc<App> {
        App::new(dir.join("settings"), Box::new(|| {}))
    }

    #[test]
    fn a_damaged_key_entry_is_noticed_when_unlocking() {
        if !flk_mount::winfsp_available() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let root = tmp.path().join("v");
        let kdf = vault_core::KdfParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        drop(Vault::create(&root, b"password", kdf).unwrap());
        let go = AtomicBool::new(false);
        app.unlock(&root, b"password", &go).unwrap();
        assert!(!app.keys_in_doubt(&root));
        app.lock_all(true, false).unwrap();
        assert!(!app.keys_in_doubt(&root));

        let config = root.join("vault.json");
        let json = fs::read_to_string(&config).unwrap();
        let start = "wrapped_key\": \"";
        let at = json.find(start).unwrap() + start.len();
        let other = if &json[at..=at] == "A" { "B" } else { "A" };
        fs::write(
            &config,
            format!("{}{other}{}", &json[..at], &json[at + 1..]),
        )
        .unwrap();
        app.unlock(&root, b"password", &go).unwrap();
        assert!(app.keys_in_doubt(&root));
        app.lock_all(true, false).unwrap();
    }

    #[test]
    fn a_backup_opens_read_only_and_locks_with_everything() {
        if !flk_mount::winfsp_available() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let (root, folder) = (tmp.path().join("v"), tmp.path().join("b"));
        let kdf = vault_core::KdfParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        let (vault, _) = Vault::create(&root, b"password", kdf).unwrap();
        vault.back_up(&folder, &mut |_| true).unwrap();
        drop(vault);
        app.add_vault(&root).unwrap();
        let wrong = app.open_backup(&root, &folder, b"wrong").unwrap_err();
        assert!(wrong.contains("does not open this backup"), "{wrong}");
        let drive = app.open_backup(&root, &folder, b"password").unwrap();
        assert_eq!(app.drive(&folder), Some(drive.clone()));
        assert!(fs::write(format!("{drive}\\x"), b"x").is_err());
        // Not listed as a vault, but locked with them.
        assert_eq!(app.vaults().len(), 1);
        assert!(!app.vaults()[0].unlocked);
        assert!(app.any_unlocked());
        let locked = app.lock_all(false, false).unwrap();
        assert_eq!(locked, ["v (backup)"]);
        assert_eq!(app.drive(&folder), None);
    }

    #[test]
    fn create_list_change_password_recover() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let (root, vault, key) = app
            .create_vault(tmp.path(), "Work Files", b"first password")
            .unwrap();
        drop(vault);
        assert!(root.join(MARKER_FILE).exists());
        let list = app.vaults();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "Work Files");
        assert!(!list[0].unlocked);

        // Settings persist.
        let again = App::new(tmp.path().join("settings"), Box::new(|| {}));
        assert_eq!(again.vaults(), list);

        assert_eq!(
            app.change_password(&root, b"wrong", b"second password"),
            Err("That password is not correct.".into())
        );
        app.change_password(&root, b"first password", b"second password")
            .unwrap();
        let shown = key.to_display_string();
        app.recover(&root, &shown, b"third password").unwrap();
        Vault::unlock(&root, b"third password").unwrap();

        // Adding the same vault again (via its marker file) does not duplicate it.
        app.add_vault(&root.join(MARKER_FILE)).unwrap();
        assert_eq!(app.vaults().len(), 1);
        app.remove_vault(&root).unwrap();
        assert!(app.vaults().is_empty());
        assert!(
            root.join("vault.json").exists(),
            "removing from the list keeps the files"
        );
    }

    #[test]
    fn rejects_bad_input() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        assert!(app.create_vault(tmp.path(), "a/b", b"password1").is_err());
        assert!(app.create_vault(tmp.path(), "  ", b"password1").is_err());
        assert!(app
            .create_vault(&tmp.path().join("missing"), "x", b"password1")
            .is_err());
        fs::create_dir(tmp.path().join("full")).unwrap();
        fs::write(tmp.path().join("full").join("x"), b"x").unwrap();
        assert!(app.create_vault(tmp.path(), "full", b"password1").is_err());
        assert!(app
            .add_vault(tmp.path())
            .unwrap_err()
            .contains("not a File Locker vault"));
        assert!(check_new_password("short", "short").is_err());
        assert!(check_new_password("long enough", "long enougH").is_err());
        assert!(check_new_password("long enough", "long enough").is_ok());
    }

    #[test]
    fn locking_everything_or_cancelling_stops_an_unlock_under_way() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let epoch = app.lock_epoch();
        let (root, vault, _) = app.create_vault(tmp.path(), "V", b"some password").unwrap();
        // Windows gets locked while the vault is on its way to being mounted.
        app.lock_all(true, false).unwrap();
        assert_eq!(
            app.mount_vault(&root, vault, epoch),
            Err(LOCKED_MEANWHILE.into())
        );
        assert!(app
            .unlock(&root, b"some password", &AtomicBool::new(true))
            .unwrap_err()
            .contains("cancelled"));
        assert!(!app.any_unlocked());
        assert!(!app.vaults()[0].busy);
    }

    #[test]
    fn a_missing_vault_folder_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let why = app(tmp.path())
            .unlock(&tmp.path().join("gone"), b"x", &AtomicBool::new(false))
            .unwrap_err();
        assert!(why.contains("was not found"), "{why}");
    }

    #[test]
    fn check_and_back_up() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let (root, vault, _) = app.create_vault(tmp.path(), "V", b"some password").unwrap();
        vault.create_file("/a").unwrap();
        drop(vault);
        assert_eq!(app.vaults()[0].backup, "No backup yet");
        let report = app
            .check_vault(&root, b"some password", &mut |_| true)
            .unwrap();
        assert_eq!((report.files, report.problems.len()), (1, 0));
        assert!(app.check_vault(&root, b"wrong", &mut |_| true).is_err());

        let dest = App::backup_folder(&root, &tmp.path().join("usb"));
        assert_eq!(dest, tmp.path().join("usb").join("V backup"));
        app.back_up(&root, b"some password", &dest, &mut |_| true)
            .unwrap();
        assert_eq!(app.vaults()[0].backup, "Backed up in the last 24 hours");
        assert_eq!(App::backup_folder(&root, &dest), dest);
        assert!(dest.join(MARKER_FILE).exists());
        assert!(app.backups_due().is_empty());
        app.update_settings(|s| s.vaults[0].backed_up = Some(now() - 31 * DAY))
            .unwrap();
        assert_eq!(app.backups_due(), ["V"]);
        assert_eq!(app.vaults()[0].backup, "Backed up 31 days ago");

        // The marker file does not get in the way of the next backup.
        app.back_up(&root, b"some password", &dest, &mut |_| true)
            .unwrap();
        let taken = tmp.path().join("taken");
        fs::create_dir(&taken).unwrap();
        fs::write(taken.join("x"), b"x").unwrap();
        assert!(app
            .back_up(&root, b"some password", &taken, &mut |_| true)
            .unwrap_err()
            .contains("not a backup"));
    }

    #[test]
    fn testing_the_recovery_key() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let (root, vault, first) = app.create_vault(tmp.path(), "V", b"some password").unwrap();
        drop(vault);
        assert_eq!(app.recovery_tested(&root), None);
        let config = fs::read(root.join("vault.json")).unwrap();

        let typed = first.to_display_string().to_lowercase();
        app.test_recovery_key(&root, &typed).unwrap();
        assert!(app.recovery_tested(&root).is_some());
        assert_eq!(fs::read(root.join("vault.json")).unwrap(), config);
        let typo = app.test_recovery_key(&root, &typed[..typed.len() - 1]);
        assert!(typo.unwrap_err().contains("not a valid recovery key"));

        // A new key must be tested anew; the old one no longer counts.
        let second = app.replace_recovery_key(&root, b"some password").unwrap();
        assert_eq!(app.recovery_tested(&root), None);
        let old = app.test_recovery_key(&root, &typed).unwrap_err();
        assert!(old.contains("only the newest recovery key works"), "{old}");
        assert_eq!(app.recovery_tested(&root), None);

        // Resetting the password with it shows that it works too.
        app.recover(&root, &second.to_display_string(), b"other password")
            .unwrap();
        assert!(app.recovery_tested(&root).is_some());
    }

    #[test]
    fn replace_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let (root, vault, first) = app.create_vault(tmp.path(), "V", b"some password").unwrap();
        vault.create_file("/a").unwrap();
        drop(vault);
        let dest = tmp.path().join("backup");
        let back_up = |password: &[u8]| app.back_up(&root, password, &dest, &mut |_| true);
        back_up(b"some password").unwrap();

        assert!(app.replace_recovery_key(&root, b"wrong").is_err());
        let second = app.replace_recovery_key(&root, b"some password").unwrap();
        let recover =
            |key: &RecoveryKey| app.recover(&root, &key.to_display_string(), b"some password");
        assert!(recover(&first).is_err());
        recover(&second).unwrap();
        assert_eq!(app.vaults()[0].backup, "Backed up in the last 24 hours");

        let stopped = app
            .replace_keys(&root, b"some password", b"new password", &mut |_| false)
            .unwrap();
        assert!(stopped.cancelled && stopped.recovery.is_none());
        assert_eq!(app.vaults()[0].backup, "Backed up in the last 24 hours");
        let report = app
            .replace_keys(&root, b"some password", b"new password", &mut |_| true)
            .unwrap();
        assert!(report.recovery.is_some());
        assert!(app.vaults()[0].backup.contains("old keys"));
        assert!(back_up(b"some password").is_err());
        back_up(b"new password").unwrap();
        assert_eq!(app.vaults()[0].backup, "Backed up in the last 24 hours");
        Vault::unlock(&dest, b"new password").unwrap();
    }

    #[test]
    fn overlapping_paths() {
        let overlap = |a: &str, b: &str| overlaps(Path::new(a), Path::new(b));
        assert!(overlap("C:\\Vault", "c:\\vault\\"));
        assert!(overlap("C:\\Vault\\d", "C:\\Vault"));
        assert!(overlap("C:\\", "C:\\Vault"));
        // A shared beginning of a name is not the same folder.
        assert!(!overlap("C:\\Vault notes.txt", "C:\\Vault"));
        assert!(!overlap("C:\\Work", "C:\\Work Vault"));
    }

    #[test]
    fn strength_meter() {
        assert_eq!(password_strength(""), (0, ""));
        assert_eq!(password_strength("abc").1, "Too short");
        assert_eq!(password_strength("abcdefgh").1, "Weak");
        assert_eq!(password_strength("Abcdefgh1!").1, "Fair");
        assert_eq!(password_strength("Correct-Horse-Battery-9").1, "Strong");
    }

    #[test]
    fn vault_root_from_marker_or_folder() {
        let root = App::vault_root(Path::new("C:\\V\\Unlock vault.flkvault"));
        assert_eq!(root, PathBuf::from("C:\\V"));
        assert_eq!(App::vault_root(Path::new("C:\\V")), PathBuf::from("C:\\V"));
        assert_eq!(key(Path::new("C:\\Vault\\")), key(Path::new("c:\\VAULT")));
    }

    const FAST: KdfParams = KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    /// An app with one vault, backed up once to `b`, and what it was told.
    fn backed_up_vault(dir: &Path) -> (Arc<App>, PathBuf, PathBuf, Arc<Mutex<Vec<String>>>) {
        let app = app(dir);
        let notices = Arc::new(Mutex::new(Vec::new()));
        let heard = notices.clone();
        app.set_on_notice(Box::new(move |title, text| {
            heard.lock().unwrap().push(format!("{title}: {text}"));
        }));
        let (root, folder) = (dir.join("v"), dir.join("b"));
        drop(Vault::create(&root, b"password", FAST).unwrap());
        app.add_vault(&root).unwrap();
        app.back_up(&root, b"password", &folder, &mut |_| true)
            .unwrap();
        (app, root, folder, notices)
    }

    #[test]
    fn locking_backs_the_vault_up_to_its_backup_folder() {
        if !flk_mount::winfsp_available() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let (app, root, folder, notices) = backed_up_vault(tmp.path());
        app.update_settings(|s| s.vaults[0].backed_up = Some(1))
            .unwrap();
        let go = AtomicBool::new(false);
        let drive = app.unlock(&root, b"password", &go).unwrap();
        fs::write(format!("{drive}\\new.txt"), b"written while unlocked").unwrap();
        assert_eq!(app.lock(&root, false, true), LockResult::Locked);
        assert_eq!(app.drive(&root), None);
        app.wait_for_backups();
        assert!(!app.backing_up());
        assert!(!app.vaults()[0].busy);
        assert!(app.entry(&root).unwrap().backed_up > Some(1));
        let heard = notices.lock().unwrap().clone();
        assert_eq!(heard.len(), 1, "{heard:?}");
        assert!(
            heard[0].starts_with("Backed up: “v” was backed up to"),
            "{heard:?}"
        );

        // The backup has the new file, and opens with the password alone.
        let drive = app.open_backup(&root, &folder, b"password").unwrap();
        let copy = fs::read(format!("{drive}\\new.txt")).unwrap();
        assert_eq!(copy, b"written while unlocked");
        app.lock_all(true, false).unwrap();
        // The vault opens again afterwards: its keys were let go.
        app.unlock(&root, b"password", &go).unwrap();
        app.lock_all(true, false).unwrap();
    }

    #[test]
    fn no_automatic_backup_when_off_without_the_drive_or_on_sleep() {
        if !flk_mount::winfsp_available() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let (app, root, folder, notices) = backed_up_vault(tmp.path());
        let go = AtomicBool::new(false);
        let cycle = |back_up: bool| {
            app.update_settings(|s| s.vaults[0].backed_up = Some(1))
                .unwrap();
            app.unlock(&root, b"password", &go).unwrap();
            app.lock_all(true, back_up).unwrap();
            app.wait_for_backups();
            app.entry(&root).unwrap().backed_up
        };
        // Locking for sleep, shutdown or quitting.
        assert_eq!(cycle(false), Some(1));
        // Turned off.
        app.update_settings(|s| s.auto_backup = false).unwrap();
        assert_eq!(cycle(true), Some(1));
        app.update_settings(|s| s.auto_backup = true).unwrap();
        // The backup drive is not connected.
        let away = tmp.path().join("away");
        fs::rename(&folder, &away).unwrap();
        assert_eq!(cycle(true), Some(1));
        assert!(!folder.exists(), "nothing was created in its place");
        // The folder is no longer a backup.
        fs::create_dir(&folder).unwrap();
        assert_eq!(cycle(true), Some(1));
        fs::remove_dir(&folder).unwrap();
        fs::rename(&away, &folder).unwrap();
        assert!(cycle(true) > Some(1));
        assert_eq!(notices.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_vault_being_backed_up_is_busy() {
        let tmp = tempfile::tempdir().unwrap();
        let app = app(tmp.path());
        let root = tmp.path().join("v");
        drop(Vault::create(&root, b"password", FAST).unwrap());
        app.add_vault(&root).unwrap();
        app.backing_up.lock().unwrap().insert(key(&root), None);
        assert!(app.vaults()[0].busy);
        assert_eq!(app.vaults()[0].backup, "Backing up…");
        let go = AtomicBool::new(false);
        let refused = app.unlock(&root, b"password", &go).unwrap_err();
        assert!(refused.contains("still working"), "{refused}");
        assert_eq!(app.while_busy(&root, || ()), None);
        app.backing_up.lock().unwrap().remove(&key(&root));
        assert_eq!(app.while_busy(&root, || ()), Some(()));
    }

    #[test]
    fn a_stopped_automatic_backup_is_not_counted() {
        let tmp = tempfile::tempdir().unwrap();
        let (app, root, folder, notices) = backed_up_vault(tmp.path());
        app.update_settings(|s| s.vaults[0].backed_up = Some(1))
            .unwrap();
        let vault = Vault::unlock(&root, b"password").unwrap();
        vault
            .create_file("/a.txt")
            .unwrap()
            .write_at(0, b"a")
            .unwrap();
        // Started before stop_backups was called.
        let epoch = app.backup_epoch.load(Ordering::SeqCst);
        app.stop_backups();
        app.auto_back_up(vault, &root, "v", &folder, epoch);
        assert_eq!(app.entry(&root).unwrap().backed_up, Some(1));
        assert!(notices.lock().unwrap().is_empty());
        // Not stopped: counted.
        let vault = Vault::unlock(&root, b"password").unwrap();
        let epoch = app.backup_epoch.load(Ordering::SeqCst);
        app.auto_back_up(vault, &root, "v", &folder, epoch);
        assert!(app.entry(&root).unwrap().backed_up > Some(1));
    }
}
