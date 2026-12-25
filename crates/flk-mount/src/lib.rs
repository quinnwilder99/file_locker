//! Mounts an unlocked vault as a Windows drive through WinFsp. Every read and
//! write goes through `vault-core`; nothing decrypted is written to disk.
//!
//! Requires WinFsp (https://winfsp.dev) to be installed.

mod fs;
mod win;

use std::fmt;

use vault_core::Vault;
use winfsp::host::{FileSystemHost, FineGuard, VolumeParams};

pub use win::{free_drive_letter, free_drive_letters};

/// How many letters [`mount_on_free_letter`] tries.
const LETTERS_TRIED: usize = 5;

/// A mounted vault. Dropping it (or calling [`unmount`](Self::unmount))
/// removes the drive, then drops the vault, which zeroizes its keys.
pub struct MountedVault {
    host: FileSystemHost<fs::VaultFs>,
    mount_point: String,
    open: fs::OpenTable,
}

#[derive(Debug)]
pub enum MountError {
    /// WinFsp is not installed or its DLL could not be loaded.
    WinFspMissing,
    /// Setting up the mount failed (e.g. the drive letter is in use).
    Failed(String),
}

impl fmt::Display for MountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MountError::WinFspMissing => {
                write!(f, "WinFsp is not installed; get it from https://winfsp.dev")
            }
            MountError::Failed(why) => write!(f, "mounting failed: {why}"),
        }
    }
}

impl std::error::Error for MountError {}

/// Mounts `vault` at `mount_point`, such as `"V:"`.
/// True if WinFsp is installed and its DLL loads.
pub fn winfsp_available() -> bool {
    winfsp::winfsp_init().is_ok()
}

pub fn mount(vault: Vault, mount_point: &str) -> Result<MountedVault, MountError> {
    mount_first(vault, &[mount_point])
}

/// Mounts `vault` at `preferred` if that drive letter is free, or else at the
/// highest free one. A letter can be taken between looking and mounting, for
/// example by another vault unlocked at the same moment: then the next free
/// letter is tried.
pub fn mount_on_free_letter(
    vault: Vault,
    preferred: Option<&str>,
) -> Result<MountedVault, MountError> {
    let free = free_drive_letters();
    let first = preferred.and_then(|p| free.iter().find(|f| f.eq_ignore_ascii_case(p)));
    let letters: Vec<&str> = first
        .into_iter()
        .chain(free.iter().filter(|f| Some(*f) != first))
        .map(String::as_str)
        .take(LETTERS_TRIED)
        .collect();
    if letters.is_empty() {
        return Err(MountError::Failed("there is no free drive letter".into()));
    }
    mount_first(vault, &letters)
}

/// Mounts `vault` at the first of `mount_points` that works.
pub fn mount_first(vault: Vault, mount_points: &[&str]) -> Result<MountedVault, MountError> {
    winfsp::winfsp_init().map_err(|_| MountError::WinFspMissing)?;
    let failed = |what: &str, e: &dyn fmt::Debug| MountError::Failed(format!("{what}: {e:?}"));

    let read_only = vault.is_read_only();
    let label = vault
        .root()
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Vault")
        .to_string();
    let context = fs::VaultFs::new(vault, label).map_err(|e| failed("security setup", &e))?;
    let open = context.open_table();

    let mut params = VolumeParams::new();
    params
        .filesystem_name("file_locker")
        .sector_size(4096)
        .sectors_per_allocation_unit(1)
        .max_component_length(255)
        .volume_creation_time(win::now_filetime())
        .volume_serial_number(win::now_filetime() as u32)
        .file_info_timeout(1000)
        .case_sensitive_search(false)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .persistent_acls(true)
        .post_cleanup_when_modified_only(true)
        // Ask Windows to drop its cached view of a file as soon as the last
        // program closes it. Otherwise the cache can keep files "open" for a
        // while, which blocks a clean lock, and keeps plaintext in memory.
        .flush_and_purge_on_cleanup(true)
        // A backup: Windows shows the drive as write-protected.
        .read_only_volume(read_only);

    // Fine-grained guard: operations run concurrently; VaultFs locks internally.
    let mut host: FileSystemHost<fs::VaultFs, FineGuard> =
        FileSystemHost::new(params, context).map_err(|e| failed("create", &e))?;
    let mut last = MountError::Failed("no drive letter to mount at".into());
    let mut mounted = None;
    for &mount_point in mount_points {
        match host.mount(mount_point) {
            Ok(()) => {
                mounted = Some(mount_point);
                break;
            }
            Err(e) => last = failed(&format!("mount at {mount_point}"), &e),
        }
    }
    let Some(mount_point) = mounted else {
        return Err(last);
    };
    if let Err(e) = host.start() {
        host.unmount();
        return Err(failed("start", &e));
    }
    Ok(MountedVault {
        host,
        mount_point: mount_point.to_string(),
        open,
    })
}

impl MountedVault {
    pub fn mount_point(&self) -> &str {
        &self.mount_point
    }

    /// Files with open handles, as paths on the drive (like `V:\Docs\a.txt`).
    /// Folders are left out: Explorer keeps folders open all the time.
    pub fn open_files(&self) -> Vec<String> {
        fs::open_files(&self.open)
            .into_iter()
            .map(|p| format!("{}{}", self.mount_point, p.replace('/', "\\")))
            .collect()
    }

    /// Removes the drive and locks the vault.
    pub fn unmount(self) {}
}

impl Drop for MountedVault {
    fn drop(&mut self) {
        self.host.stop();
        self.host.unmount();
    }
}
