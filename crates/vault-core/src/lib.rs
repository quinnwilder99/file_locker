//! Core of file_locker: the on-disk vault format, key management, and
//! file-content and file-name encryption. See `docs/DESIGN.md`.

mod config;
mod content;
#[cfg(test)]
mod crash_tests;
mod disk;
mod encoding;
mod error;
#[cfg(test)]
mod format_vectors;
mod fs_util;
mod in_use;
mod journal;
mod keys;
mod names;
mod secret;
mod vault;

pub use content::VaultFile;
pub use error::{Error, Result};
pub use keys::{KdfParams, RecoveryKey};
pub use vault::care::{BackupReport, CheckReport, OnProgress, Problem, Progress};
pub use vault::rekey::KeysReplaced;
pub use vault::versions::{BackupVersion, KEEP_DAYS};
pub use vault::{Entry, EntryKind, Stats, Vault};

/// Fills `buf` from the operating system's CSPRNG.
pub(crate) fn random_fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Random(e.to_string()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
