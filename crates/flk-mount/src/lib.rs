//! Mounts an unlocked vault as a Windows drive through WinFsp. Every read and
//! write goes through `vault-core`; nothing decrypted is written to disk.
//!
//! Requires WinFsp (https://winfsp.dev) to be installed.

mod fs;
mod win;

use std::fmt;
use std::sync::{Arc, Mutex};

use vault_core::Vault;
use winfsp::host::{FileSystemHost, FineGuard, VolumeParams};

pub use win::{free_drive_letter, free_drive_letters};

/// How many letters [`mount_on_free_letter`] tries.
const LETTERS_TRIED: usize = 5;

/// A mounted vault. Dropping it (or calling [`unmount`](Self::unmount))
/// removes the drive, then drops the vault, which zeroizes its keys.
pub struct MountedVault {
    /// `None` only while being dropped.
    host: Option<FileSystemHost<fs::VaultFs>>,
    mount_point: String,
    open: fs::OpenTable,
    vault: Arc<Vault>,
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
    let preferred = preferred.map(str::to_string);
    mount_with(vault, move || {
        let free = free_drive_letters();
        let first =
            preferred.and_then(|p| free.iter().find(|f| f.eq_ignore_ascii_case(&p)).cloned());
        first
            .clone()
            .into_iter()
            .chain(free.into_iter().filter(|f| Some(f) != first.as_ref()))
            .take(LETTERS_TRIED)
            .collect()
    })
}

/// Mounts `vault` at the first of `mount_points` that works.
pub fn mount_first(vault: Vault, mount_points: &[&str]) -> Result<MountedVault, MountError> {
    let letters: Vec<String> = mount_points.iter().map(|m| m.to_string()).collect();
    mount_with(vault, move || letters)
}

/// Only one mount at a time in this process looks for a free letter and
/// takes it, so that two vaults unlocked at once do not pick the same ones.
static CHOOSING_LETTER: Mutex<()> = Mutex::new(());

/// Mounts `vault` at the first of the letters `choose` gives that works.
/// `choose` runs when no other mount of this process is choosing.
fn mount_with(
    vault: Vault,
    choose: impl FnOnce() -> Vec<String>,
) -> Result<MountedVault, MountError> {
    winfsp::winfsp_init().map_err(|_| MountError::WinFspMissing)?;
    let failed = |what: &str, e: &dyn fmt::Debug| MountError::Failed(format!("{what}: {e:?}"));

    let read_only = vault.is_read_only();
    let label = vault
        .root()
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Vault")
        .to_string();
    let vault = Arc::new(vault);
    let context =
        fs::VaultFs::new(vault.clone(), label).map_err(|e| failed("security setup", &e))?;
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
    let mut last = MountError::Failed("there is no free drive letter".into());
    let mut mounted = None;
    {
        let _choosing = CHOOSING_LETTER.lock().unwrap_or_else(|e| e.into_inner());
        for mount_point in choose() {
            match host.mount(mount_point.as_str()) {
                Ok(()) => {
                    mounted = Some(mount_point);
                    break;
                }
                Err(e) => last = failed(&format!("mount at {mount_point}"), &e),
            }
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
        host: Some(host),
        mount_point,
        open,
        vault,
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

    /// Removes the drive but keeps the vault open, for work that must happen
    /// right after locking (an automatic backup) without asking for the
    /// password again. Its keys are zeroized when the returned vault is dropped.
    pub fn unmount_keeping_vault(self) -> Option<Vault> {
        let vault = self.vault.clone();
        drop(self);
        // The file system is gone, and with it the only other reference.
        Arc::into_inner(vault)
    }
}

impl Drop for MountedVault {
    fn drop(&mut self) {
        if let Some(mut host) = self.host.take() {
            host.stop();
            host.unmount();
        }
    }
}
