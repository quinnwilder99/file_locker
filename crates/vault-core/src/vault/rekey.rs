//! Replacing a vault's keys, for when a password or recovery key may be known
//! to someone else.
//!
//! Whoever had an old key and a copy of the vault may know the master key and
//! every file's own key, so wrapping those again is not enough: everything is
//! encrypted anew. The new files are written next to the old ones, which works
//! because storage folders are named by a keyed hash and so never clash:
//!
//! 1. `rekey.json` lists the old and the new storage folders.
//! 2. The new tree is written, read back and compared.
//! 3. `vault.json` is replaced. This one step switches to the new keys.
//! 4. The old tree is deleted, and the lists in `rekey.json` are cleared.
//!
//! Interrupted before step 3, the vault is as it was, plus leftovers that the
//! next attempt removes. They are not removed on unlocking: on another PC, a
//! sync program may have delivered the list but not yet the new `vault.json`.
//! Interrupted later, unlocking finishes step 4.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::care::{copy_times, OnProgress, Problem, Progress, Survey, Watched, STORAGE};
use super::{password_slot, recovery_slot, remove_storage, DirRef, Entry, EntryKind, Node, Vault};
use crate::config::{VaultConfig, BACKUP_FILE, CONFIG_FILE};
use crate::content::Sealer;
use crate::fs_util::{read_small, write_atomic, write_atomic_with};
use crate::in_use::{Marker, Use};
use crate::journal::{JOURNAL_DIR, JOURNAL_SUFFIX};
use crate::keys::{MasterKey, RecoveryKey};
use crate::{content, hex, random_fill, Error, Result};

const REKEY_INFO: &str = "rekey.json";

/// What became of [`Vault::replace_keys`].
#[derive(Default)]
pub struct KeysReplaced {
    /// The new recovery key, which must be shown to the user: it is never
    /// stored. `None` if the keys were not replaced.
    pub recovery: Option<RecoveryKey>,
    pub files: u64,
    /// Damage found, because of which the vault was left as it was.
    pub problems: Vec<Problem>,
    /// Stopped early; the vault is as it was.
    pub cancelled: bool,
    /// Some files encrypted with the old keys could not be deleted yet.
    /// Unlocking the vault tries again.
    pub leftovers: bool,
}

/// Contents of `rekey.json`. Storage folders are given as `XX/YYYY...`, below `d`.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub(super) struct RekeyInfo {
    /// The root folder's storage under each earlier set of keys. Tells an
    /// older backup of this vault from a backup of another vault.
    earlier_roots: Vec<String>,
    pending: Option<Pending>,
}

#[derive(Serialize, Deserialize)]
struct Pending {
    /// The root folder's storage comes first.
    old: Vec<String>,
    new: Vec<String>,
}

/// Which side of the switch an unfinished replacement stopped on.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Unfinished {
    BeforeSwitch,
    AfterSwitch,
}

impl RekeyInfo {
    /// A missing or unreadable file means that no keys were replaced.
    pub(super) fn read(root: &Path) -> Self {
        let info: Option<Self> = read_small(&root.join(REKEY_INFO), 1 << 28)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        info.filter(Self::is_valid).unwrap_or_default()
    }

    /// Folders are deleted by these names, so they must be nothing but
    /// storage folders.
    fn is_valid(&self) -> bool {
        let pending = self.pending.iter().flat_map(|p| p.old.iter().chain(&p.new));
        self.earlier_roots.iter().chain(pending).all(|name| {
            name.len() == 33
                && name.bytes().enumerate().all(|(i, b)| match i {
                    2 => b == b'/',
                    _ => b.is_ascii_digit() || b.is_ascii_uppercase(),
                })
        })
    }

    fn write(&self, root: &Path) -> Result<()> {
        let json = serde_json::to_vec_pretty(self).expect("rekey info serializes");
        write_atomic(&root.join(REKEY_INFO), &json)
    }

    /// Keeps the history with the backup `dest`, for a vault restored from it.
    pub(super) fn copy_history(&self, dest: &Path) -> Result<()> {
        if self.earlier_roots.is_empty() {
            return Ok(());
        }
        let history = Self {
            earlier_roots: self.earlier_roots.clone(),
            pending: None,
        };
        history.write(dest)
    }

    /// Whether `folder` holds this vault as it was under earlier keys.
    pub(super) fn has_earlier_keys(&self, folder: &Path) -> bool {
        self.earlier_roots
            .iter()
            .any(|r| storage_path(folder, r).is_dir())
    }

    /// Storage folders of an unfinished replacement, of both trees.
    pub(super) fn pending_storages(&self, root: &Path) -> HashSet<PathBuf> {
        self.pending
            .iter()
            .flat_map(|p| p.old.iter().chain(&p.new))
            .map(|name| storage_path(root, name))
            .collect()
    }
}

/// Whether a replacement of the keys is unfinished, so that the spare
/// `vault.json` may hold keys other than the current ones.
pub(super) fn is_pending(root: &Path) -> bool {
    RekeyInfo::read(root).pending.is_some()
}

fn storage_path(root: &Path, name: &str) -> PathBuf {
    root.join(STORAGE).join(&name[..2]).join(&name[3..])
}

fn storage_name(storage: &Path) -> String {
    let part = |p: Option<&Path>| {
        p.and_then(Path::file_name)
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    };
    format!("{}/{}", part(storage.parent()), part(Some(storage)))
}

/// One folder, as it is and as it will be.
struct Planned {
    old: DirRef,
    new: DirRef,
    /// Folders come with their new folder ID.
    items: Vec<(Entry, Node, Option<String>)>,
}

impl Vault {
    /// Replaces the recovery key. The old one no longer opens this vault, but
    /// still opens copies made before; if someone else may know it, use
    /// [`replace_keys`](Self::replace_keys).
    pub fn replace_recovery_key(&mut self) -> Result<RecoveryKey> {
        let recovery = RecoveryKey::generate()?;
        let mut config = self.config.clone();
        config.replace_slot(recovery_slot(&self.master, &recovery)?);
        config.save(&self.root)?;
        self.config = config;
        Ok(recovery)
    }

    /// Encrypts the whole vault anew under new keys, a new password and a new
    /// recovery key. Fails if the vault is open elsewhere. For a while this
    /// needs free space for a second copy of it.
    ///
    /// Until everything is written and verified the vault stays as it was, so
    /// stopping, a failure or a crash loses nothing. If any part of the vault
    /// is damaged it is left as it was, because that part would be lost.
    pub fn replace_keys(
        &mut self,
        new_password: &[u8],
        on_progress: OnProgress,
    ) -> Result<KeysReplaced> {
        let (_replacing, already) = Marker::create(&self.root, Use::ReplacingKeys);
        if already {
            return Err(Error::InUse);
        }
        // Without this vault's own marker, any that is left is another's.
        self.in_use = Marker::none();
        let (marker, open_elsewhere) = Marker::create(&self.root, Use::Open);
        self.in_use = marker;
        if open_elsewhere {
            return Err(Error::InUse);
        }
        // `vault.json` may have changed since this vault was opened.
        let is_ours = |file: &str| {
            VaultConfig::read(&self.root, file).is_ok_and(|c| c.to_json() == self.config.to_json())
        };
        if !is_ours(CONFIG_FILE) && (is_pending(&self.root) || !is_ours(BACKUP_FILE)) {
            return Err(Error::InUse);
        }

        match self.unfinished_replacement() {
            Some(Unfinished::BeforeSwitch) => self.discard_new_tree()?,
            Some(Unfinished::AfterSwitch) => self.delete_old_tree(on_progress)?,
            None => {}
        }
        let survey = self.survey()?;
        if !survey.problems.is_empty() {
            return Ok(KeysReplaced {
                problems: survey.problems,
                ..KeysReplaced::default()
            });
        }
        self.check_free_space(survey.bytes)?;

        let master = MasterKey::generate()?;
        let recovery = RecoveryKey::generate()?;
        let kdf = self.kdf_for_new_password();
        let slots = vec![
            password_slot(&master, new_password, &kdf)?,
            recovery_slot(&master, &recovery)?,
        ];
        let next = Self::open(&self.root, VaultConfig::new(kdf, slots), master);
        // Soon these will be the only ways in, so make sure that they work.
        for opened in [
            next.config.open_with_password(new_password)?,
            next.config.open_with_recovery_key(&recovery)?,
        ] {
            if opened.as_bytes() != next.master.as_bytes() {
                return Err(Error::Integrity("the new keys do not work".into()));
            }
        }

        let plan = self.plan(&next)?;
        let mut info = RekeyInfo::read(&self.root);
        info.pending = Some(Pending {
            old: plan.iter().map(|p| storage_name(&p.old.storage)).collect(),
            new: plan.iter().map(|p| storage_name(&p.new.storage)).collect(),
        });
        info.write(&self.root)?;

        let mut report = KeysReplaced::default();
        let result = self
            .write_new_tree(&next, &plan, &survey, on_progress, &mut report)
            .and_then(|()| {
                let switch = !report.cancelled && report.problems.is_empty();
                if switch {
                    next.config.save_main(&self.root)?;
                }
                Ok(switch)
            });
        if !matches!(result, Ok(true)) {
            // Whatever cannot be removed now is removed by the next attempt.
            let _ = self.discard_new_tree();
            return result.map(|_| report);
        }

        *self = next;
        report.recovery = Some(recovery);
        report.leftovers = self.delete_old_tree(on_progress).is_err();
        Ok(report)
    }

    /// Lists every folder with the new one that will replace it, root first.
    fn plan(&self, next: &Vault) -> Result<Vec<Planned>> {
        let mut plan = Vec::new();
        let mut folders = vec![(self.root_dir(), next.root_dir())];
        while let Some((old, new)) = folders.pop() {
            let mut items = Vec::new();
            for (entry, node) in self.read_dir(&old)? {
                let id = match entry.kind {
                    EntryKind::File => None,
                    EntryKind::Dir => {
                        let mut raw = [0u8; 16];
                        random_fill(&mut raw)?;
                        let id = hex(&raw);
                        folders.push((self.open_dir(&old, &node)?, next.dir_ref(id.clone())));
                        Some(id)
                    }
                };
                items.push((entry, node, id));
            }
            plan.push(Planned { old, new, items });
        }
        Ok(plan)
    }

    fn write_new_tree(
        &self,
        next: &Vault,
        plan: &[Planned],
        survey: &Survey,
        on_progress: OnProgress,
        report: &mut KeysReplaced,
    ) -> Result<()> {
        let before = fingerprint(survey);
        let mut progress = Progress {
            // Each file is read once to encrypt it, and once to verify it.
            total: survey.bytes * 2,
            ..Progress::default()
        };
        let paths: HashMap<&Path, &str> = survey
            .files
            .iter()
            .map(|f| (f.stored.as_path(), f.path.as_str()))
            .collect();
        for folder in plan {
            next.make_storage(&folder.new)?;
            for (entry, node, id) in &folder.items {
                let target = next.node(&folder.new, &entry.name)?;
                if let Some(id) = id {
                    if target.long_name.is_some() {
                        target.prepare()?;
                    } else {
                        fs::create_dir_all(&target.path)?;
                    }
                    write_atomic(&target.dir_id(), id.as_bytes())?;
                    copy_times(&fs::metadata(&node.path)?, &target.path)?;
                    continue;
                }
                let stored = node.contents();
                let path = paths.get(stored.as_path()).copied().unwrap_or_default();
                progress.current = path.into();
                target.prepare()?;
                let result = self.re_encrypt(
                    next,
                    &stored,
                    &target.contents(),
                    &mut progress,
                    on_progress,
                    &mut report.cancelled,
                );
                if report.cancelled {
                    return Ok(());
                }
                match result {
                    Ok(()) => report.files += 1,
                    Err(Error::Integrity(_) | Error::Corrupt(_)) => {
                        report.problems.push(Problem {
                            path: path.into(),
                            what: "damaged, or changed by something other than File Locker".into(),
                        });
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if !report.problems.is_empty() {
            return Ok(());
        }

        // The new tree must hold everything, and the old one must not have
        // changed meanwhile, as it could from another PC or by a sync program.
        let written = next.survey()?;
        let complete = written.problems.is_empty()
            && written.folders == survey.folders
            && written.files.len() == survey.files.len()
            && (written.files.iter().zip(&survey.files)).all(|(a, b)| a.path == b.path);
        if !complete {
            return Err(Error::Integrity(
                "the newly encrypted copy is not complete".into(),
            ));
        }
        let after = self.survey()?;
        if after.folders != survey.folders || fingerprint(&after) != before {
            return Err(Error::NotAllowed(
                "replace the keys while something else is changing the vault",
            ));
        }
        // Undo data of the old files, all of which were just found intact.
        let journals = fs::read_dir(self.root.join(JOURNAL_DIR));
        for item in journals.into_iter().flatten().flatten() {
            if item.file_name().to_string_lossy().ends_with(JOURNAL_SUFFIX) {
                fs::remove_file(item.path())?;
            }
        }
        Ok(())
    }

    /// Encrypts one stored file under `next`'s keys, then reads it back and
    /// compares it with the original.
    fn re_encrypt(
        &self,
        next: &Vault,
        stored: &Path,
        target: &Path,
        progress: &mut Progress,
        on_progress: OnProgress,
        cancelled: &mut bool,
    ) -> Result<()> {
        let source = File::open(stored)?;
        let meta = source.metadata()?;
        let written = write_atomic_with(target, |w| {
            let reader = Watched {
                inner: source,
                progress: &mut *progress,
                on_progress: &mut *on_progress,
                cancelled: &mut *cancelled,
            };
            let mut out = Hashing {
                hash: Sha256::new(),
                inner: Sealer::new(&next.keys.content, w)?,
            };
            content::decrypt(&self.keys.content, BufReader::new(reader), &mut out)?;
            out.inner.finish()?;
            Ok(out.hash.finalize())
        })?;
        let reader = Watched {
            inner: File::open(target)?,
            progress,
            on_progress,
            cancelled,
        };
        let mut read_back = Hashing {
            hash: Sha256::new(),
            inner: io::sink(),
        };
        let checked = content::decrypt(&next.keys.content, BufReader::new(reader), &mut read_back);
        let intact = match checked {
            Ok(_) => read_back.hash.finalize() == written,
            Err(Error::Integrity(_) | Error::Corrupt(_)) => false,
            Err(e) => return Err(e),
        };
        if !intact {
            // The original is fine, so this is not a problem in the vault.
            return Err(Error::Io(io::Error::other(
                "a newly written file differs from what was written; the disk may be failing",
            )));
        }
        copy_times(&meta, target)
    }

    pub(super) fn unfinished_replacement(&self) -> Option<Unfinished> {
        let pending = RekeyInfo::read(&self.root).pending?;
        let live = storage_name(&self.root_dir().storage);
        if pending.new.contains(&live) {
            Some(Unfinished::AfterSwitch)
        } else if pending.old.contains(&live) {
            Some(Unfinished::BeforeSwitch)
        } else {
            None
        }
    }

    /// Deletes the old tree if an earlier replacement got past the switch but
    /// did not finish. If that fails, the next unlock tries again.
    pub(super) fn finish_replacement(&self) {
        if self.unfinished_replacement() == Some(Unfinished::AfterSwitch) {
            let _ = self.delete_old_tree(&mut |_| true);
        }
    }

    /// Step 4: this vault has the new keys; removes the old tree.
    fn delete_old_tree(&self, on_progress: OnProgress) -> Result<()> {
        let mut info = RekeyInfo::read(&self.root);
        let Some(pending) = &info.pending else {
            return Ok(());
        };
        let survey = self.survey()?;
        if !survey.problems.is_empty() {
            return Err(Error::Corrupt("the new files are not complete".into()));
        }
        // The spare `vault.json` must not lead to the old tree any more.
        self.config.save(&self.root)?;
        for name in &pending.old {
            on_progress(&Progress::default());
            let storage = storage_path(&self.root, name);
            if !survey.storages.contains(&storage) {
                remove_storage(&storage)?;
            }
        }
        info.earlier_roots.extend(pending.old.first().cloned());
        info.pending = None;
        info.write(&self.root)
    }

    /// Before the switch: this vault has the old keys; removes the new tree.
    fn discard_new_tree(&self) -> Result<()> {
        let mut info = RekeyInfo::read(&self.root);
        let Some(pending) = &info.pending else {
            return Ok(());
        };
        let in_use = self.survey()?.storages;
        for name in &pending.new {
            let storage = storage_path(&self.root, name);
            if !in_use.contains(&storage) {
                remove_storage(&storage)?;
            }
        }
        info.pending = None;
        info.write(&self.root)
    }

    fn check_free_space(&self, vault_size: u64) -> Result<()> {
        // Files take up a little more than their size, and the disk should
        // not end up completely full.
        let needed = vault_size + vault_size / 50 + 16 * 1024 * 1024;
        match free_space(&self.root) {
            Some(free) if free < needed => Err(Error::Io(io::Error::new(
                io::ErrorKind::StorageFull,
                format!(
                    "replacing the keys needs {} MB of free space where the vault is, but only {} MB is free",
                    needed.div_ceil(1 << 20),
                    free >> 20
                ),
            ))),
            _ => Ok(()),
        }
    }
}

type Fingerprint = Vec<(PathBuf, Option<(u64, Option<SystemTime>)>)>;

/// Differs once any file in the vault has changed.
fn fingerprint(survey: &Survey) -> Fingerprint {
    survey
        .files
        .iter()
        .map(|f| {
            let meta = fs::metadata(&f.stored).ok();
            (f.stored.clone(), meta.map(|m| (m.len(), m.modified().ok())))
        })
        .collect()
}

/// Bytes this user can still write to the disk that holds `path`.
#[cfg(windows)]
fn free_space(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut free = 0u64;
    // SAFETY: `wide` ends in NUL, `free` outlives the call, and the other
    // results may be null.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free)
}

#[cfg(not(windows))]
fn free_space(_path: &Path) -> Option<u64> {
    None
}

/// Hashes what passes through.
struct Hashing<W> {
    hash: Sha256,
    inner: W,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
