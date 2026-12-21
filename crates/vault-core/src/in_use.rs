//! Tells every File Locker process on this PC which vaults are open.
//!
//! Replacing a vault's keys deletes its old files, so nothing else may have it
//! open: it would go on writing to folders that no longer count, or save the
//! old `vault.json` again. Two named Windows objects per vault prevent that:
//! one exists while the vault is open anywhere, the other while its keys are
//! being replaced. Each side first creates its own and then looks for the
//! other, so they cannot miss each other. Windows removes them when their
//! process ends, so a crash leaves nothing behind.
//!
//! Another PC that uses the same folder over a network is not noticed.

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::hex;

/// Exists for as long as this value.
#[allow(dead_code)] // only held
pub(crate) struct Marker(#[cfg(windows)] Option<std::os::windows::io::OwnedHandle>);

#[derive(Clone, Copy)]
pub(crate) enum Use {
    Open,
    ReplacingKeys,
}

/// One name for a vault, however its path is spelled.
fn name(root: &Path, kind: Use) -> String {
    let path = std::fs::canonicalize(root).unwrap_or_else(|_| root.into());
    let hash = Sha256::digest(path.to_string_lossy().to_lowercase().as_bytes());
    let kind = match kind {
        Use::Open => "open",
        Use::ReplacingKeys => "replacing-keys",
    };
    // Global: also seen by programs of other users who are signed in.
    format!("Global\\FileLocker.{kind}.{}", hex(&hash[..16]))
}

#[cfg(windows)]
mod sys {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};

    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND,
    };
    use windows_sys::Win32::System::Threading::{
        CreateMutexW, OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE,
    };

    fn wide(name: &str) -> Vec<u16> {
        name.encode_utf16().chain([0]).collect()
    }

    /// Returns the object, and whether it existed before.
    pub(super) fn create(name: &str) -> (Option<OwnedHandle>, bool) {
        let name = wide(name);
        // SAFETY: `name` ends in NUL; a non-null result is a handle that
        // nothing else owns.
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            let error = GetLastError();
            if handle.is_null() {
                // Most likely it exists and belongs to a program with more rights.
                return (None, true);
            }
            let handle = OwnedHandle::from_raw_handle(handle);
            (Some(handle), error == ERROR_ALREADY_EXISTS)
        }
    }

    pub(super) fn exists(name: &str) -> bool {
        let name = wide(name);
        // SAFETY: as above.
        unsafe {
            let handle = OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr());
            if handle.is_null() {
                return GetLastError() != ERROR_FILE_NOT_FOUND;
            }
            drop(OwnedHandle::from_raw_handle(handle));
            true
        }
    }
}

impl Marker {
    pub(crate) fn none() -> Self {
        Self(
            #[cfg(windows)]
            None,
        )
    }

    /// Marks the vault, and tells whether it already was marked.
    #[cfg(windows)]
    pub(crate) fn create(root: &Path, kind: Use) -> (Self, bool) {
        let (handle, existed) = sys::create(&name(root, kind));
        (Self(handle), existed)
    }

    #[cfg(windows)]
    pub(crate) fn exists(root: &Path, kind: Use) -> bool {
        sys::exists(&name(root, kind))
    }

    #[cfg(not(windows))]
    pub(crate) fn create(root: &Path, kind: Use) -> (Self, bool) {
        let _ = name(root, kind);
        (Self(), false)
    }

    #[cfg(not(windows))]
    pub(crate) fn exists(_root: &Path, _kind: Use) -> bool {
        false
    }
}
