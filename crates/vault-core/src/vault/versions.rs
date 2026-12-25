//! Earlier versions in a backup. A backup is a mirror of the vault, so on its
//! own it would pass on a mistake: a deleted file, or one that a program or
//! ransomware overwrote, would be gone from the backup too. Instead, whatever
//! a backup would delete or overwrite moves into `versions/<time>/`.
//!
//! Each version is itself a small vault, with the same keys: the files that
//! were set aside, at their old places, and the folder entries that lead to
//! them. It opens like any vault, best read-only ([`Vault::open_backup`]), and
//! shows the files as they were in the backup before.
//!
//! Moving within the backup drive costs neither time nor space. Versions are
//! kept for [`KEEP_DAYS`]; older ones, and the oldest when the backup drive
//! runs out of space, are deleted.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::Vault;
use crate::config::{BACKUP_FILE, CONFIG_FILE};
use crate::fs_util::{exists, free_space, read_small, refuse_links, write_atomic, MAX_PART_LEN};
use crate::{Error, Result};

pub(super) const VERSIONS: &str = "versions";
const VERSION_INFO: &str = "version.json";
/// How long earlier versions are kept.
pub const KEEP_DAYS: u64 = 90;
/// Left free on the backup drive, beyond what a backup is expected to write.
const SPARE_SPACE: u64 = 64 << 20;

/// An earlier version kept in a backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupVersion {
    /// A vault folder, to open with [`Vault::open_backup`].
    pub path: PathBuf,
    /// When the backup that set these files aside was made.
    pub made: SystemTime,
    /// How many files were set aside, and their size, encrypted.
    pub files: u64,
    pub bytes: u64,
}

#[derive(Serialize, Deserialize)]
struct VersionInfo {
    note: String,
    /// Seconds since 1970.
    made: u64,
    files: u64,
    bytes: u64,
}

/// The files a backup held before it is updated, each with the small files
/// (folder IDs and long names) that lead to it, relative to the backup.
pub(super) struct Before {
    files: HashMap<PathBuf, Vec<PathBuf>>,
    parts: HashMap<PathBuf, Vec<u8>>,
}

impl Before {
    /// Reads what the backup `dest`, made with this vault's keys, holds.
    pub(super) fn read(vault: &Vault, dest: &Path) -> Result<Self> {
        let backup = vault.twin(dest)?;
        let survey = backup.survey()?;
        let relative = |p: &Path| p.strip_prefix(dest).map(Path::to_path_buf).ok();
        let mut parts = HashMap::new();
        for part in &survey.parts {
            if let (Some(rel), Ok(bytes)) = (relative(part), read_small(part, MAX_PART_LEN)) {
                parts.insert(rel, bytes);
            }
        }
        let mut files = HashMap::new();
        for found in &survey.files {
            let Some(rel) = relative(&found.stored) else {
                continue;
            };
            // The entries of every folder on the way, then the file's own.
            let mut chain = Vec::new();
            let mut at = String::new();
            for name in found.path.split('/').filter(|n| !n.is_empty()) {
                at = format!("{at}/{name}");
                for part in survey.entry_parts.get(&at).into_iter().flatten() {
                    chain.extend(relative(part));
                }
            }
            files.insert(rel, chain);
        }
        Ok(Self { files, parts })
    }
}

/// Sets aside files of one backup run into a new version.
pub(super) struct Keeper {
    dest: PathBuf,
    before: Before,
    config: Vec<u8>,
    dir: Option<PathBuf>,
    pub(super) files: u64,
    pub(super) bytes: u64,
}

impl Keeper {
    /// `config` is the `vault.json` that opens the files set aside.
    pub(super) fn new(dest: &Path, before: Before, config: Vec<u8>) -> Self {
        Self {
            dest: dest.into(),
            before,
            config,
            dir: None,
            files: 0,
            bytes: 0,
        }
    }

    /// Moves the file at `rel` in the backup into the version, if it is a file
    /// the backup held. Returns whether it did.
    pub(super) fn keep(&mut self, rel: &Path) -> Result<bool> {
        let Some(chain) = self.before.files.get(rel).cloned() else {
            return Ok(false);
        };
        let from = self.dest.join(rel);
        let Ok(meta) = fs::symlink_metadata(&from) else {
            return Ok(false);
        };
        if !meta.is_file() {
            return Ok(false);
        }
        let dir = self.start()?;
        for part in &chain {
            let to = dir.join(part);
            if exists(&to)? {
                continue;
            }
            let bytes =
                self.before.parts.get(part).ok_or_else(|| {
                    Error::Corrupt(format!("{} could not be read", part.display()))
                })?;
            refuse_links(&self.dest, &to)?;
            fs::create_dir_all(to.parent().expect("inside the version"))?;
            write_atomic(&to, bytes)?;
        }
        let to = dir.join(rel);
        refuse_links(&self.dest, &to)?;
        fs::create_dir_all(to.parent().expect("inside the version"))?;
        fs::rename(&from, &to)?;
        self.files += 1;
        self.bytes += meta.len();
        Ok(true)
    }

    fn start(&mut self) -> Result<PathBuf> {
        if let Some(dir) = &self.dir {
            return Ok(dir.clone());
        }
        let versions = self.dest.join(VERSIONS);
        refuse_links(&self.dest, &versions)?;
        let stamp = stamp(now());
        let mut dir = versions.join(&stamp);
        let mut n = 1;
        while exists(&dir)? {
            n += 1;
            dir = versions.join(format!("{stamp} ({n})"));
        }
        fs::create_dir_all(&dir)?;
        write_atomic(&dir.join(BACKUP_FILE), &self.config)?;
        write_atomic(&dir.join(CONFIG_FILE), &self.config)?;
        self.dir = Some(dir.clone());
        Ok(dir)
    }

    /// Notes what the version holds. Without this it is still a valid vault.
    pub(super) fn finish(self) -> Result<()> {
        if let Some(dir) = &self.dir {
            let info = VersionInfo {
                note: "Files that a backup of a File Locker vault replaced or deleted, as they were before. Open this folder as a vault, with the vault's password.".into(),
                made: now(),
                files: self.files,
                bytes: self.bytes,
            };
            let json = serde_json::to_vec_pretty(&info).expect("version info serializes");
            write_atomic(&dir.join(VERSION_INFO), &json)?;
        }
        Ok(())
    }
}

/// The earlier versions in the backup `dest`, newest first.
pub fn backup_versions(dest: &Path) -> Vec<BackupVersion> {
    let Ok(items) = fs::read_dir(dest.join(VERSIONS)) else {
        return Vec::new();
    };
    let mut versions: Vec<BackupVersion> = items
        .flatten()
        .filter(|i| i.file_type().is_ok_and(|t| t.is_dir()))
        .map(|i| i.path())
        .filter(|p| p.join(CONFIG_FILE).is_file() || p.join(BACKUP_FILE).is_file())
        .map(|path| {
            let info: Option<VersionInfo> = read_small(&path.join(VERSION_INFO), 1 << 16)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok());
            // An interrupted backup leaves a version without its info.
            let made = info
                .as_ref()
                .and_then(|i| UNIX_EPOCH.checked_add(Duration::from_secs(i.made)))
                .or_else(|| fs::metadata(&path).and_then(|m| m.modified()).ok())
                .unwrap_or(UNIX_EPOCH);
            BackupVersion {
                made,
                files: info.as_ref().map_or(0, |i| i.files),
                bytes: info.as_ref().map_or(0, |i| i.bytes),
                path,
            }
        })
        .collect();
    versions.sort_by(|a, b| b.made.cmp(&a.made).then_with(|| b.path.cmp(&a.path)));
    versions
}

/// Deletes versions older than [`KEEP_DAYS`]. Returns how many.
pub(super) fn remove_expired(dest: &Path) -> Result<u64> {
    let limit = SystemTime::now() - Duration::from_secs(KEEP_DAYS * 24 * 60 * 60);
    let mut removed = 0;
    for version in backup_versions(dest) {
        if version.made < limit {
            remove_version(dest, &version.path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Deletes the oldest versions until `needed` bytes and some to spare are free
/// on the backup drive, or no versions are left. Returns how many it deleted.
pub(super) fn make_space(dest: &Path, needed: u64) -> Result<u64> {
    let mut removed = 0;
    let mut oldest_first = backup_versions(dest);
    oldest_first.reverse();
    for version in oldest_first {
        match free_space(dest) {
            Some(free) if free < needed.saturating_add(SPARE_SPACE) => {}
            _ => break,
        }
        remove_version(dest, &version.path)?;
        removed += 1;
    }
    Ok(removed)
}

fn remove_version(dest: &Path, dir: &Path) -> Result<()> {
    refuse_links(dest, dir)?;
    Ok(fs::remove_dir_all(dir)?)
}

/// Gives versions made with `root_storage`, the vault's present keys, the
/// present `vault.json`, so that they open with the present password.
pub(super) fn update_configs(dest: &Path, root_storage: &Path, config: &[u8]) -> Result<()> {
    for version in backup_versions(dest) {
        if version.path.join(root_storage).is_dir() {
            write_atomic(&version.path.join(BACKUP_FILE), config)?;
            write_atomic(&version.path.join(CONFIG_FILE), config)?;
        }
    }
    Ok(())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `2026-12-24 153005` in UTC: sorts by time, and is valid as a folder name.
fn stamp(secs: u64) -> String {
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let (y, m, d) = civil_from_days(days as i64);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}{:02}{:02}",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// Year, month and day of a day count since 1970 (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps() {
        assert_eq!(stamp(0), "1970-01-01 000000");
        assert_eq!(stamp(1_798_126_205), "2026-12-24 153005");
        assert_eq!(stamp(951_782_400), "2000-02-29 000000");
    }
}
