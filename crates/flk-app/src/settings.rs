//! Settings and the list of known vaults, saved as JSON in
//! `%APPDATA%\File Locker\settings.json`. Nothing secret is stored here.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::{env, fs, io};

use serde::{Deserialize, Serialize};

const FILE: &str = "settings.json";
/// A damaged settings file is kept under this name, because the next save
/// would otherwise destroy the vault list in it.
const DAMAGED_FILE: &str = "settings.damaged.json";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub vaults: Vec<VaultEntry>,
    pub lock_on_sleep: bool,
    pub lock_on_windows_lock: bool,
    /// Lock after this many idle minutes; 0 means never.
    pub idle_minutes: u32,
    pub open_explorer: bool,
    /// Ctrl+Alt+L locks every vault.
    pub hotkey: bool,
    /// A vault is backed up when it is locked, to the folder it was last
    /// backed up to, if that is at hand.
    pub auto_backup: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            vaults: Vec::new(),
            lock_on_sleep: true,
            lock_on_windows_lock: true,
            idle_minutes: 0,
            open_explorer: true,
            hotkey: true,
            auto_backup: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultEntry {
    pub path: PathBuf,
    pub name: String,
    /// The drive letter used last time, reused when free.
    #[serde(default)]
    pub drive: Option<String>,
    /// The folder this vault was last backed up to.
    #[serde(default)]
    pub backup: Option<PathBuf>,
    /// When that backup was completed, in seconds since 1970.
    #[serde(default)]
    pub backed_up: Option<u64>,
    /// The vault's keys were replaced since then.
    #[serde(default)]
    pub backup_has_old_keys: bool,
    /// When the user last showed that they have the recovery key, in seconds
    /// since 1970: by testing it or resetting the password with it.
    #[serde(default)]
    pub recovery_tested: Option<u64>,
}

/// Where settings live. `FILE_LOCKER_DATA_DIR` overrides it (tests, portable use).
pub fn data_dir() -> PathBuf {
    if let Some(dir) = env::var_os("FILE_LOCKER_DATA_DIR") {
        return dir.into();
    }
    env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("File Locker")
}

/// Distinguishes a File Locker running with its own `FILE_LOCKER_DATA_DIR`
/// from the user's normal one, so that they never talk to each other. Empty
/// for the normal one. The GUI tests compute the same text.
pub fn instance_suffix() -> String {
    env::var_os("FILE_LOCKER_DATA_DIR")
        .map(|dir| suffix_for(&dir.to_string_lossy()))
        .unwrap_or_default()
}

fn suffix_for(dir: &str) -> String {
    let id: Vec<char> = dir
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    // Window class names are limited to 256 characters.
    let tail = &id[id.len().saturating_sub(150)..];
    format!(".{}", tail.iter().collect::<String>())
}

/// Where the log file lives: `%LOCALAPPDATA%\File Locker`.
pub fn log_dir() -> PathBuf {
    if let Some(dir) = env::var_os("FILE_LOCKER_DATA_DIR") {
        return dir.into();
    }
    env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("File Locker")
}

impl Settings {
    /// Loads settings; a missing or unreadable file gives the defaults.
    pub fn load_from(dir: &Path) -> Self {
        match fs::read(dir.join(FILE)) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                log::warn!("settings damaged, using defaults; kept as {DAMAGED_FILE}: {e}");
                if let Err(e) = fs::write(dir.join(DAMAGED_FILE), &bytes) {
                    log::warn!("could not keep the damaged settings: {e}");
                }
                Self::default()
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(e) => {
                log::warn!("settings unreadable, using defaults: {e}");
                Self::default()
            }
        }
    }

    /// Saves atomically (temporary file, flushed to disk, then rename), so a
    /// power cut leaves either the old settings or the new ones.
    pub fn save_to(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!("{FILE}.tmp"));
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&serde_json::to_vec_pretty(self).expect("settings serialize"))?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, dir.join(FILE))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_names_are_safe_for_mutexes_and_window_classes() {
        assert_eq!(suffix_for("C:\\Temp\\App Data"), ".c__temp_app_data");
        assert_eq!(suffix_for(&"x".repeat(400)).len(), 151);
    }

    #[test]
    fn round_trips_and_tolerates_bad_files() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Settings::load_from(dir.path()), Settings::default());

        let s = Settings {
            idle_minutes: 20,
            vaults: vec![VaultEntry {
                path: "D:\\Vaults\\Work".into(),
                name: "Work".into(),
                drive: Some("V:".into()),
                backup: Some("E:\\Work backup".into()),
                backed_up: Some(1_800_000_000),
                backup_has_old_keys: true,
                recovery_tested: Some(1_800_000_100),
            }],
            ..Settings::default()
        };
        s.save_to(dir.path()).unwrap();
        assert_eq!(Settings::load_from(dir.path()), s);

        fs::write(dir.path().join(FILE), b"{ not json").unwrap();
        assert_eq!(Settings::load_from(dir.path()), Settings::default());

        // The damaged file survives the next save.
        Settings::default().save_to(dir.path()).unwrap();
        assert_eq!(
            fs::read(dir.path().join(DAMAGED_FILE)).unwrap(),
            b"{ not json"
        );

        // Unknown and missing fields are fine (older or newer versions).
        fs::write(dir.path().join(FILE), br#"{"hotkey": false, "future": 1}"#).unwrap();
        let loaded = Settings::load_from(dir.path());
        assert!(!loaded.hotkey && loaded.lock_on_sleep);
    }
}
