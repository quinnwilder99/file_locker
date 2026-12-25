//! Looking after a vault: checking that everything in it can still be read, and
//! keeping a verified backup of it.
//!
//! Both must run while nothing else is changing the vault. Nothing decrypted is
//! written anywhere: a backup is a copy of the encrypted files.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::rekey::{RekeyInfo, Unfinished};
use super::versions::{self, Before, Keeper};
use super::{DirRef, EntryKind, Vault, CONTENTS_FILE, DIR_ID_FILE, LONG_NAME_FILE};
use crate::config::{SlotKind, VaultConfig, BACKUP_FILE, CONFIG_FILE};
use crate::fs_util::{
    exists, is_empty_dir, read_small, refuse_links, write_atomic, write_atomic_with, MAX_PART_LEN,
};
use crate::names::{self, ENTRY_SUFFIX, SHORTENED_SUFFIX};
use crate::{content, Error, Result};

/// Marks a folder as a backup made by [`Vault::back_up`]. Without it a folder
/// is never updated: it could be a copy of the vault that someone works in.
const BACKUP_INFO: &str = "backup.json";
pub(super) const STORAGE: &str = "d";

/// Removing more files than this from a backup, and more than half of it, looks
/// like the vault lost them rather than like tidying up.
const MANY_REMOVED: usize = 20;

#[derive(Debug, Clone, Default)]
pub struct Progress {
    /// Encrypted bytes read so far, and in all.
    pub done: u64,
    pub total: u64,
    /// Path in the vault of the file being read.
    pub current: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Path in the vault, or empty if the problem is not with one entry.
    pub path: String,
    pub what: String,
}

#[derive(Debug, Default)]
pub struct CheckReport {
    pub files: u64,
    pub folders: u64,
    pub bytes: u64,
    pub problems: Vec<Problem>,
    /// Damage that was put right, in words.
    pub repaired: Vec<String>,
    /// Stopped early: the numbers cover only what was checked.
    pub cancelled: bool,
}

#[derive(Debug, Default)]
pub struct BackupReport {
    /// The vault as it was found. Files with problems were not copied; the
    /// backup keeps the last good copy of them, if it had one.
    pub check: CheckReport,
    pub copied: u64,
    pub unchanged: u64,
    pub removed: u64,
    /// Files the backup replaced or removed, kept as an earlier version.
    pub versioned: u64,
    /// Earlier versions deleted: expired, or to make room.
    pub versions_removed: u64,
    /// Files no longer in the vault that were left in the backup, because
    /// there were suspiciously many or because the vault has problems.
    pub kept: u64,
    /// The vault's keys were replaced, but it has problems, so the backup was
    /// left as it was: it still opens with the old keys.
    pub kept_old_keys: bool,
}

/// Called often; returns false to stop.
pub type OnProgress<'a> = &'a mut dyn FnMut(&Progress) -> bool;

#[derive(Serialize, Deserialize)]
struct BackupInfo {
    note: String,
    /// Seconds since 1970 of the last complete backup.
    completed: Option<u64>,
}

/// Everything reachable in the vault, before any contents are read.
#[derive(Default)]
pub(super) struct Survey {
    pub(super) files: Vec<Found>,
    /// Small files that hold names and folder IDs.
    pub(super) parts: Vec<PathBuf>,
    pub(super) storages: HashSet<PathBuf>,
    pub(super) folders: u64,
    pub(super) bytes: u64,
    pub(super) problems: Vec<Problem>,
    /// Paths of entries that the drive does not show.
    hidden: Vec<String>,
    /// By path in the vault: the small files of its entry (folder ID, long name).
    pub(super) entry_parts: HashMap<String, Vec<PathBuf>>,
}

pub(super) struct Found {
    pub(super) stored: PathBuf,
    pub(super) path: String,
}

impl Vault {
    /// Reads and authenticates everything in the vault, and restores
    /// `vault.json` from its spare copy, or the other way round, if one of the
    /// two is damaged.
    pub fn check_contents(&self, on_progress: OnProgress) -> Result<CheckReport> {
        let repaired = self.repair_config()?;
        let mut survey = self.survey()?;
        let hidden = std::mem::take(&mut survey.hidden);
        let mut report = self.examine(survey, on_progress, &mut |_| Ok(()))?;
        report.repaired = repaired;
        report.problems.extend(hidden.into_iter().map(|path| Problem {
            path,
            what: "Windows does not allow this name, so it is not shown on the drive. File Locker does not make such names: did this vault come from someone else? Rename it with `flk mv`".into(),
        }));
        report.problems.extend(self.config_problem());
        if let Some(unfinished) = self.unfinished_replacement() {
            let what = match unfinished {
                Unfinished::BeforeSwitch => {
                    "replacing the keys was interrupted. Nothing is lost and the old keys still apply; replace them again to finish"
                }
                Unfinished::AfterSwitch => {
                    "the keys were replaced, but the files encrypted with the old keys could not all be deleted; unlock the vault again to retry"
                }
            };
            report.problems.push(Problem {
                path: String::new(),
                what: what.into(),
            });
        }
        Ok(report)
    }

    /// Makes `dest` an exact, verified copy of the encrypted vault. `dest` must
    /// be missing, empty, or an earlier backup of this vault, of which only the
    /// differences are written. What the backup held and would lose is kept in
    /// an earlier version (see the `versions` module).
    ///
    /// Every file is authenticated before it goes into the backup, so damage
    /// never replaces a good copy, and is compared after it was written.
    pub fn back_up(&self, dest: &Path, on_progress: OnProgress) -> Result<BackupReport> {
        self.prepare_backup(dest)?;
        // What the backup holds before anything changes, under these keys.
        let same_keys = dest.join(self.relative(&self.root_dir().storage)?).is_dir();
        let before = if same_keys {
            Some(Before::read(self, dest)?)
        } else {
            None
        };
        write_info(dest, last_completed(dest))?;
        let config = if self.keys_in_doubt() {
            // What opened the vault is good, at least.
            self.config.clone()
        } else {
            VaultConfig::load(&self.root)?
        };
        let history = RekeyInfo::read(&self.root);
        // If the vault's keys were replaced since, the backup keeps opening
        // with the old ones until every file is there under the new ones.
        let old_keys = history.has_earlier_keys(dest);
        let doubtful = self.config_problem();
        // Of two different copies one is damaged, and it may be this one. Then
        // the backup keeps its own, which is known to have been good.
        if !old_keys && (doubtful.is_none() || VaultConfig::load(dest).is_err()) {
            config.save(dest)?;
        }

        let survey = self.survey()?;
        let mut keeper = before.map(|b| Keeper::new(dest, b, config.to_json()));
        let mut report = BackupReport::default();
        // Versions go first when the backup drive is too full for the changes.
        let needed: u64 = survey
            .files
            .iter()
            .map(|f| {
                let size = fs::metadata(&f.stored).map_or(0, |m| m.len());
                let target = self.relative(&f.stored).map(|r| dest.join(r));
                let there = target.ok().and_then(|t| fs::metadata(t).ok());
                if there.is_some_and(|m| m.len() == size) {
                    0
                } else {
                    size
                }
            })
            .sum();
        report.versions_removed += versions::make_space(dest, needed)?;
        let wanted = survey.files.len() + survey.parts.len();
        for storage in &survey.storages {
            let target = dest.join(self.relative(storage)?);
            make_room(dest, &target)?;
            fs::create_dir_all(target)?;
        }
        for part in &survey.parts {
            let bytes = read_small(part, MAX_PART_LEN)?;
            let target = dest.join(self.relative(part)?);
            if read_small(&target, MAX_PART_LEN).ok().as_ref() != Some(&bytes) {
                make_room(dest, &target)?;
                write_atomic(&target, &bytes)?;
            }
        }
        let mut expected: HashSet<PathBuf> = survey
            .files
            .iter()
            .map(|f| &f.stored)
            .chain(&survey.parts)
            .map(|p| self.relative(p))
            .collect::<Result<_>>()?;
        expected.extend(
            survey
                .storages
                .iter()
                .map(|s| self.relative(s))
                .collect::<Result<Vec<_>>>()?,
        );

        let parts = survey.parts.clone();
        report.check = self.examine(survey, on_progress, &mut |stored| {
            let rel = self.relative(stored)?;
            let target = dest.join(&rel);
            if mirror(stored, &target, dest, &rel, keeper.as_mut())? {
                report.copied += 1;
            } else {
                report.unchanged += 1;
            }
            Ok(())
        })?;
        report.check.problems.extend(doubtful);
        if report.check.cancelled {
            return Ok(report);
        }
        if old_keys {
            if !report.check.problems.is_empty() {
                report.kept_old_keys = true;
                return Ok(report);
            }
            config.save_main(dest)?;
            config.save(dest)?;
        }
        history.copy_history(dest)?;

        let (extras, present) = leftovers(dest, &expected)?;
        // Under new keys every file of the backup is replaced, so what counts
        // is whether there used to be far more of them.
        let many = extras.len() > MANY_REMOVED
            && if old_keys {
                extras.len() > wanted * 2
            } else {
                extras.len() * 2 > present
            };
        if many || !report.check.problems.is_empty() {
            report.kept = extras.len() as u64;
        } else {
            for extra in &extras {
                let rel = extra.strip_prefix(dest).expect("found under dest");
                if let Some(keeper) = keeper.as_mut() {
                    if keeper.keep(rel)? {
                        report.removed += 1;
                        continue;
                    }
                }
                // Of a link to a folder, `remove_dir` removes only the link.
                if fs::symlink_metadata(extra)?.is_symlink() && extra.is_dir() {
                    fs::remove_dir(extra)?;
                } else {
                    fs::remove_file(extra)?;
                }
                report.removed += 1;
            }
            remove_empty_folders(dest, &dest.join(STORAGE), &expected)?;
        }
        // The folder around a folder ID carries the dates of the user's folder.
        for folder in parts.iter().filter_map(|p| p.parent()) {
            let target = dest.join(self.relative(folder)?);
            copy_times(&fs::metadata(folder)?, &target)?;
        }
        if let Some(keeper) = keeper {
            report.versioned = keeper.files;
            keeper.finish()?;
        }
        let root = self.relative(&self.root_dir().storage)?;
        versions::update_configs(dest, &root, &config.to_json())?;
        report.versions_removed += versions::remove_expired(dest)?;
        write_info(dest, Some(now()))?;
        Ok(report)
    }

    /// When `dest`, a backup made by [`back_up`](Self::back_up), was last completed.
    pub fn backup_time(dest: &Path) -> Option<SystemTime> {
        last_completed(dest).and_then(|s| UNIX_EPOCH.checked_add(std::time::Duration::from_secs(s)))
    }

    fn prepare_backup(&self, dest: &Path) -> Result<()> {
        // Resolves links and drive aliases, which plain paths would hide.
        let here = fs::canonicalize(&self.root)?;
        let into_itself = Error::NotAllowed("back up a vault into itself");
        if !exists(dest)? {
            // The nearest folder that exists says where the new one would be.
            let full = std::path::absolute(dest)?;
            for parent in full.ancestors().skip(1) {
                if exists(parent)? {
                    if fs::canonicalize(parent)?.starts_with(&here) {
                        return Err(into_itself);
                    }
                    break;
                }
            }
            return Ok(fs::create_dir_all(dest)?);
        }
        if !dest.is_dir() {
            return Err(Error::AlreadyExists(dest.display().to_string()));
        }
        let there = fs::canonicalize(dest)?;
        if here.starts_with(&there) || there.starts_with(&here) {
            return Err(into_itself);
        }
        if is_empty_dir(dest)? {
            return Ok(());
        }
        if !exists(&dest.join(BACKUP_INFO))? {
            return Err(Error::AlreadyExists(dest.display().to_string()));
        }
        // The root folder's place depends on nothing but the vault's keys. A
        // backup broken off before it had any storage is started over.
        let same_vault = dest.join(self.relative(&self.root_dir().storage)?).is_dir()
            || RekeyInfo::read(&self.root).has_earlier_keys(dest);
        match VaultConfig::load(dest) {
            Ok(_) if same_vault => Ok(()),
            Ok(theirs)
                if theirs.slot(SlotKind::Recovery)?.wrapped_key
                    == self.config.slot(SlotKind::Recovery)?.wrapped_key =>
            {
                Ok(())
            }
            Err(_) if !exists(&dest.join(STORAGE))? => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(Error::NotAllowed(
                "put this backup where another vault is backed up",
            )),
        }
    }

    fn relative(&self, path: &Path) -> Result<PathBuf> {
        path.strip_prefix(&self.root)
            .map(Path::to_path_buf)
            .map_err(|_| Error::Corrupt(format!("{} is outside the vault", path.display())))
    }

    /// Decrypts every file found, and calls `each` with those that are intact.
    /// An error from `each` ends the whole run.
    fn examine(&self, survey: Survey, on_progress: OnProgress, each: Each) -> Result<CheckReport> {
        let mut report = CheckReport {
            folders: survey.folders,
            problems: survey.problems,
            ..CheckReport::default()
        };
        let mut progress = Progress {
            total: survey.bytes,
            ..Progress::default()
        };
        for found in survey.files {
            progress.current = found.path.clone();
            if !on_progress(&progress) {
                report.cancelled = true;
                break;
            }
            let before = progress.done;
            let mut cancelled = false;
            let result = File::open(&found.stored)
                .map_err(Error::from)
                .and_then(|file| {
                    let source = Watched {
                        inner: file,
                        progress: &mut progress,
                        on_progress,
                        cancelled: &mut cancelled,
                    };
                    content::decrypt(&self.keys.content, BufReader::new(source), io::sink())
                });
            if cancelled {
                report.cancelled = true;
                break;
            }
            let read = progress.done - before;
            match result {
                Ok(_) => {
                    each(&found.stored)?;
                    report.files += 1;
                    report.bytes += read;
                }
                Err(e) => {
                    report.files += 1;
                    report.problems.push(Problem {
                        path: found.path,
                        what: describe(&e),
                    });
                }
            }
        }
        report
            .problems
            .sort_by(|a, b| (&a.path, &a.what).cmp(&(&b.path, &b.what)));
        Ok(report)
    }

    /// Finds every file and folder, noting what is wrong instead of giving up.
    pub(super) fn survey(&self) -> Result<Survey> {
        let mut survey = Survey::default();
        let mut folders = vec![(self.root_dir(), String::new())];
        survey.storages.insert(self.root_dir().storage);
        while let Some((dir, path)) = folders.pop() {
            self.survey_folder(&dir, &path, &mut survey, &mut folders);
        }
        self.find_unreachable(&mut survey);
        survey.files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(survey)
    }

    fn survey_folder(
        &self,
        dir: &DirRef,
        path: &str,
        survey: &mut Survey,
        folders: &mut Vec<(DirRef, String)>,
    ) {
        let shown = if path.is_empty() { "/" } else { path };
        let problems = &mut survey.problems;
        let mut problem = |path: &str, what: String| {
            problems.push(Problem {
                path: path.into(),
                what,
            })
        };
        let items = match fs::read_dir(&dir.storage) {
            Ok(items) => items,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                problem(
                    shown,
                    "the folder's storage is missing: it was empty, or its contents are lost"
                        .into(),
                );
                return;
            }
            Err(e) => {
                problem(shown, describe(&e.into()));
                return;
            }
        };
        for item in items {
            let parsed = match &item {
                Ok(item) => self.parse_item(dir, item),
                Err(e) => {
                    problem(shown, format!("the folder could not be read in full: {e}"));
                    continue;
                }
            };
            let stored = item.expect("checked above").path();
            let stored_name = || {
                stored
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned()
            };
            let (entry, node) = match parsed {
                Ok(Some(found)) => found,
                Ok(None) => {
                    // Leftovers of interrupted writes are fine, unless they
                    // hold contents whose name is lost.
                    let holds = |file: &str| exists(&stored.join(file)).unwrap_or(false);
                    if stored_name().ends_with(SHORTENED_SUFFIX)
                        && (holds(CONTENTS_FILE) || holds(DIR_ID_FILE))
                    {
                        problem(
                            shown,
                            format!("an item in this folder lost its name ({})", stored_name()),
                        );
                    }
                    continue;
                }
                Err(e) => {
                    problem(
                        shown,
                        format!(
                            "an item in this folder cannot be read, perhaps a copy made by a sync program ({}): {}",
                            stored_name(),
                            describe(&e)
                        ),
                    );
                    continue;
                }
            };
            let path = format!("{path}/{}", entry.name);
            if names::validate_new_name(&entry.name).is_err() {
                survey.hidden.push(path.clone());
            }
            if node.long_name.is_some() {
                survey.parts.push(node.path.join(LONG_NAME_FILE));
                let parts = survey.entry_parts.entry(path.clone()).or_default();
                parts.push(node.path.join(LONG_NAME_FILE));
            }
            match entry.kind {
                EntryKind::File => {
                    let stored = node.contents();
                    survey.bytes += fs::metadata(&stored).map_or(0, |m| m.len());
                    survey.files.push(Found { stored, path });
                }
                EntryKind::Dir => match self.open_dir(dir, &node) {
                    Ok(child) => {
                        survey.folders += 1;
                        survey.parts.push(node.dir_id());
                        let parts = survey.entry_parts.entry(path.clone()).or_default();
                        parts.push(node.dir_id());
                        if survey.storages.insert(child.storage.clone()) {
                            folders.push((child, path));
                        } else {
                            problem(&path, "the folder appears twice in the vault".into());
                        }
                    }
                    Err(e) => problem(&path, describe(&e)),
                },
            }
        }
    }

    /// Notes stored items that no folder leads to any more.
    fn find_unreachable(&self, survey: &mut Survey) {
        let pending = RekeyInfo::read(&self.root).pending_storages(&self.root);
        let mut folders = 0;
        let mut items = 0;
        for outer in subfolders(&self.root.join(STORAGE)) {
            for storage in subfolders(&outer) {
                if survey.storages.contains(&storage) || pending.contains(&storage) {
                    continue;
                }
                let lost = fs::read_dir(&storage)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .filter(|i| {
                        let name = i.file_name();
                        let name = name.to_string_lossy();
                        name.ends_with(ENTRY_SUFFIX) || name.ends_with(SHORTENED_SUFFIX)
                    })
                    .count();
                items += lost;
                folders += usize::from(lost > 0);
            }
        }
        if items > 0 {
            survey.problems.push(Problem {
                path: String::new(),
                what: format!(
                    "{items} items in {folders} folders are stored, but the folders' names are lost"
                ),
            });
        }
    }

    /// Whether the two copies of `vault.json` differ, so that the password or
    /// the recovery key may work with only one of them, or no more at all.
    pub fn keys_in_doubt(&self) -> bool {
        self.config_problem().is_some()
    }

    /// Both copies of `vault.json` can be read, but they differ. Which of the
    /// two is damaged cannot be told without the password and the recovery key.
    fn config_problem(&self) -> Option<Problem> {
        let main = VaultConfig::read(&self.root, CONFIG_FILE).ok()?;
        let spare = VaultConfig::read(&self.root, BACKUP_FILE).ok()?;
        // Until a replacement of the keys is finished they differ rightly.
        if main.to_json() == spare.to_json() || self.unfinished_replacement().is_some() {
            return None;
        }
        Some(Problem {
            path: String::new(),
            what: "vault.json and its spare copy differ, so the password or the recovery key may no longer work. Set a new recovery key to put this right".into(),
        })
    }

    /// Restores whichever of `vault.json` and its spare copy is damaged.
    fn repair_config(&self) -> Result<Vec<String>> {
        if self.read_only {
            return Ok(Vec::new());
        }
        let main = VaultConfig::read(&self.root, CONFIG_FILE);
        let spare = VaultConfig::read(&self.root, BACKUP_FILE);
        let (good, damaged) = match (main, spare) {
            (Ok(_), Ok(_)) => return Ok(Vec::new()),
            (Ok(good), Err(_)) => (good, BACKUP_FILE),
            (Err(_), Ok(good)) => (good, CONFIG_FILE),
            (Err(e), Err(_)) => return Err(e),
        };
        good.save(&self.root)?;
        Ok(vec![format!(
            "{damaged} was missing or damaged and has been restored"
        )])
    }
}

type Each<'a> = &'a mut dyn FnMut(&Path) -> Result<()>;

/// Reports progress while a file is read, and can stop it.
pub(super) struct Watched<'a, 'b> {
    pub(super) inner: File,
    pub(super) progress: &'a mut Progress,
    pub(super) on_progress: &'a mut (dyn FnMut(&Progress) -> bool + 'b),
    pub(super) cancelled: &'a mut bool,
}

impl Read for Watched<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.progress.done += n as u64;
        if !(self.on_progress)(self.progress) {
            *self.cancelled = true;
            return Err(io::Error::other("stopped"));
        }
        Ok(n)
    }
}

/// Makes `target`, `rel` in the backup `dest`, the same as the file `stored`.
/// What it replaces goes to `keeper`. Returns whether anything had to be written.
fn mirror(
    stored: &Path,
    target: &Path,
    dest: &Path,
    rel: &Path,
    keeper: Option<&mut Keeper>,
) -> Result<bool> {
    let mut source = File::open(stored)?;
    let meta = source.metadata()?;
    let same = match File::open(target) {
        Ok(mut old) if old.metadata()?.is_file() => same_contents(&mut source, &mut old)?,
        _ => false,
    };
    if !same {
        if let Some(keeper) = keeper {
            keeper.keep(rel)?;
        }
        make_room(dest, target)?;
        let mut from = File::open(stored)?;
        let written = write_atomic_with(target, |w| {
            let mut hash = Sha256::new();
            copy_hashing(&mut from, w, &mut hash)?;
            Ok(hash.finalize())
        })?;
        let mut hash = Sha256::new();
        copy_hashing(&mut File::open(target)?, &mut io::sink(), &mut hash)?;
        if hash.finalize() != written {
            return Err(Error::Integrity(format!(
                "the copy at {} differs from what was written; the backup disk may be failing",
                target.display()
            )));
        }
    }
    if fs::metadata(target)?.modified().ok() != meta.modified().ok() {
        copy_times(&meta, target)?;
    }
    Ok(!same)
}

/// Gives `target` the dates in `meta`. A stored item's dates are those of the
/// user's file or folder.
pub(super) fn copy_times(meta: &fs::Metadata, target: &Path) -> Result<()> {
    let mut times = fs::FileTimes::new();
    if let Ok(modified) = meta.modified() {
        times = times.set_modified(modified);
    }
    #[cfg(windows)]
    if let Ok(created) = meta.created() {
        use std::os::windows::fs::FileTimesExt;
        times = times.set_created(created);
    }
    super::open_for_attributes(target)?.set_times(times)?;
    Ok(())
}

fn same_contents(a: &mut File, b: &mut File) -> io::Result<bool> {
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let (mut x, mut y) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    loop {
        let n = content::read_full(a, &mut x)?;
        // A copy that cannot be read is written again.
        let Ok(m) = content::read_full(b, &mut y) else {
            return Ok(false);
        };
        if x[..n] != y[..m] {
            return Ok(false);
        }
        if n == 0 {
            return Ok(true);
        }
    }
}

fn copy_hashing(from: &mut File, to: &mut dyn Write, hash: &mut Sha256) -> io::Result<()> {
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = content::read_full(from, &mut buf)?;
        if n == 0 {
            return Ok(());
        }
        hash.update(&buf[..n]);
        to.write_all(&buf[..n])?;
    }
}

/// Clears whatever would stop `target` from being a file or folder: a file
/// where a folder above it must be, or the other kind of entry in its place.
fn make_room(dest: &Path, target: &Path) -> Result<()> {
    refuse_links(dest, target)?;
    let relative = target.strip_prefix(dest).unwrap_or(target);
    let mut above = dest.to_path_buf();
    for part in relative.parent().into_iter().flatten() {
        above.push(part);
        if above.is_file() {
            fs::remove_file(&above)?;
        }
    }
    fs::create_dir_all(&above)?;
    // An entry that was a folder holds only its `dir.id` and long name.
    let is_entry = target.extension().is_some_and(|e| e == &ENTRY_SUFFIX[1..]);
    if is_entry && target.is_dir() {
        fs::remove_dir_all(target)?;
    }
    Ok(())
}

/// Files under the backup's storage that should not be there, and how many
/// files there are in all.
fn leftovers(dest: &Path, expected: &HashSet<PathBuf>) -> Result<(Vec<PathBuf>, usize)> {
    let mut extras = Vec::new();
    let mut count = 0;
    let mut folders = vec![dest.join(STORAGE)];
    while let Some(folder) = folders.pop() {
        for item in fs::read_dir(&folder)? {
            let item = item?;
            if item.file_type()?.is_dir() {
                folders.push(item.path());
                continue;
            }
            count += 1;
            let path = item.path();
            let relative = path.strip_prefix(dest).expect("found under dest");
            if !expected.contains(relative) {
                extras.push(path);
            }
        }
    }
    Ok((extras, count))
}

fn remove_empty_folders(dest: &Path, folder: &Path, expected: &HashSet<PathBuf>) -> Result<()> {
    for child in subfolders(folder) {
        remove_empty_folders(dest, &child, expected)?;
        let relative = child.strip_prefix(dest).expect("found under dest");
        if !expected.contains(relative) && is_empty_dir(&child)? {
            fs::remove_dir(&child)?;
        }
    }
    Ok(())
}

fn subfolders(folder: &Path) -> Vec<PathBuf> {
    fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|i| i.file_type().is_ok_and(|t| t.is_dir()))
        .map(|i| i.path())
        .collect()
}

fn describe(error: &Error) -> String {
    match error {
        Error::Integrity(_) => "damaged, or changed by something other than File Locker".into(),
        Error::Corrupt(_) => "damaged".into(),
        Error::Io(e) => format!("could not be read: {e}"),
        other => other.to_string(),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write_info(dest: &Path, completed: Option<u64>) -> Result<()> {
    let info = BackupInfo {
        note: "File Locker updates this folder when you back up your vault. Do not work in it: \
               changes made here are overwritten."
            .into(),
        completed,
    };
    write_atomic(
        &dest.join(BACKUP_INFO),
        &serde_json::to_vec_pretty(&info).expect("backup info serializes"),
    )
}

fn last_completed(dest: &Path) -> Option<u64> {
    let info: BackupInfo =
        serde_json::from_slice(&read_small(&dest.join(BACKUP_INFO), 1 << 16).ok()?).ok()?;
    info.completed
}
