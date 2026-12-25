use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use crate::{hex, random_fill, Error, Result};

/// Writes `path` by streaming into a temporary file in the same folder, syncing
/// it, then renaming it into place, so readers never see a half-written file.
/// The temporary file is removed if `write` fails.
pub(crate) fn write_atomic_with<T>(
    path: &Path,
    write: impl FnOnce(&mut BufWriter<File>) -> Result<T>,
) -> Result<T> {
    let tmp = temp_path_beside(path)?;
    let result: Result<T> = (|| {
        let file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let mut writer = BufWriter::new(file);
        let value = write(&mut writer)?;
        let file = writer.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(value)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// A fresh temporary name in `path`'s folder. Listings skip these names.
pub(crate) fn temp_path_beside(path: &Path) -> Result<PathBuf> {
    let dir = path.parent().ok_or_else(|| {
        Error::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path has no parent",
        ))
    })?;
    let mut tag = [0u8; 8];
    random_fill(&mut tag)?;
    Ok(dir.join(format!(".{}.tmp", hex(&tag))))
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_with(path, |w| Ok(w.write_all(bytes)?))
}

/// Reads a file that is small if it is genuine. A damaged or planted one could
/// be of any size, so more than `max` bytes are refused.
pub(crate) fn read_small(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "too large"));
    }
    Ok(bytes)
}

/// Reads one of the vault's text files, which hold a name or a folder ID.
/// `None` if it does not exist.
pub(crate) fn read_part(path: &Path) -> Result<Option<String>> {
    let damaged = || Error::Corrupt(format!("{} is not valid", path.display()));
    match read_small(path, MAX_PART_LEN) {
        Ok(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| damaged()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(damaged()),
        Err(e) => Err(e.into()),
    }
}

/// Longer than any encrypted name.
pub(crate) const MAX_PART_LEN: u64 = 4096;

/// Fails if anything on the way from `base` (not included) to `path` is a
/// symbolic link or junction. File Locker never makes any in a vault; a planted
/// one could make it write or delete elsewhere.
pub(crate) fn refuse_links(base: &Path, path: &Path) -> Result<()> {
    let mut at = base.to_path_buf();
    for part in path.strip_prefix(base).unwrap_or(path) {
        at.push(part);
        match fs::symlink_metadata(&at) {
            Ok(meta) if meta.is_symlink() => return Err(link_error(&at)),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub(crate) fn link_error(path: &Path) -> Error {
    Error::Corrupt(format!("{} is a link to somewhere else", path.display()))
}

/// Bytes this user can still write to the disk that holds `path`.
#[cfg(windows)]
pub(crate) fn free_space(path: &Path) -> Option<u64> {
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
pub(crate) fn free_space(_path: &Path) -> Option<u64> {
    None
}

/// True if `path` exists, without following symlinks.
pub(crate) fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn is_empty_dir(path: &Path) -> Result<bool> {
    Ok(fs::read_dir(path)?.next().is_none())
}
