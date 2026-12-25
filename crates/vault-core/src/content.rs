//! File contents: a header holding a random per-file key wrapped by the vault
//! content key, then 64 KiB chunks sealed with AES-256-GCM.
//!
//! ```text
//! header  = "FLKF" | version (1) | header nonce (12) | wrapped file key (32 + 16 tag)
//! chunk   = nonce (12) | ciphertext (≤ 64 KiB) | tag (16)
//! aad     = header nonce | chunk index (u64 BE) | is-last (u8)
//! ```
//!
//! Every chunk gets a fresh random nonce, so rewriting a chunk never reuses one.
//! The final chunk is always shorter than a full chunk (possibly empty), and the
//! AAD marks it as last, so truncation, reordering and appending are detected.

use std::cmp::Ordering;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

use crate::disk::Disk;
use crate::fs_util::temp_path_beside;
use crate::journal::{self, Journal};
use crate::secret::SecretBytes;

use crate::{random_fill, Error, Result};

pub(crate) const CHUNK_LEN: usize = 64 * 1024;
const MAGIC: &[u8; 4] = b"FLKF";
const VERSION: u8 = 1;
pub(crate) const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const FILE_KEY_LEN: usize = 32;
/// More than any disk holds, and small enough that sizes never overflow.
const MAX_LEN: u64 = 1 << 60;
const TOO_LONG: Error = Error::NotAllowed("make a file longer than the largest possible size");
pub(crate) const HEADER_LEN: usize = MAGIC.len() + 1 + NONCE_LEN + FILE_KEY_LEN + TAG_LEN;
pub(crate) const CHUNK_OVERHEAD: usize = NONCE_LEN + TAG_LEN;
pub(crate) const SEALED_CHUNK_LEN: usize = CHUNK_LEN + CHUNK_OVERHEAD;

/// Plaintext size of an encrypted file of `sealed_len` bytes, or `None` if no
/// valid file has that size.
pub(crate) fn plaintext_len(sealed_len: u64) -> Option<u64> {
    let body = sealed_len.checked_sub(HEADER_LEN as u64)?;
    let full_chunks = body / SEALED_CHUNK_LEN as u64;
    let last = (body % SEALED_CHUNK_LEN as u64).checked_sub(CHUNK_OVERHEAD as u64)?;
    Some(full_chunks * CHUNK_LEN as u64 + last)
}

/// Encrypts `input` to `output`. Returns the number of plaintext bytes.
pub(crate) fn encrypt(
    content_key: &[u8; 32],
    mut input: impl Read,
    mut output: impl Write,
) -> Result<u64> {
    let mut sealer = Sealer::new(content_key, &mut output)?;
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_LEN]);
    let mut total = 0u64;
    loop {
        let len = read_full(&mut input, &mut buf)?;
        sealer.write_all(&buf[..len])?;
        total += len as u64;
        if len < CHUNK_LEN {
            break;
        }
    }
    sealer.finish()?;
    Ok(total)
}

/// Encrypts what is written to it into a new file with its own key. The file
/// is complete only after [`finish`](Self::finish).
pub(crate) struct Sealer<W: Write> {
    output: W,
    cipher: Aes256Gcm,
    header_nonce: [u8; NONCE_LEN],
    index: u64,
    /// The chunk being filled; never left full.
    chunk: Zeroizing<Vec<u8>>,
}

impl<W: Write> Sealer<W> {
    pub(crate) fn new(content_key: &[u8; 32], mut output: W) -> Result<Self> {
        let (header, header_nonce, file_key) = new_header(content_key)?;
        output.write_all(&header)?;
        Ok(Self {
            output,
            cipher: cipher(&file_key),
            header_nonce,
            index: 0,
            chunk: Zeroizing::new(Vec::with_capacity(CHUNK_LEN)),
        })
    }

    pub(crate) fn finish(mut self) -> Result<()> {
        self.seal(true)?;
        Ok(self.output.flush()?)
    }

    fn seal(&mut self, last: bool) -> io::Result<()> {
        let mut nonce = [0u8; NONCE_LEN];
        random_fill(&mut nonce).map_err(io::Error::other)?;
        let sealed = self
            .cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &self.chunk,
                    aad: &chunk_aad(&self.header_nonce, self.index, last),
                },
            )
            .expect("AES-GCM encryption of a 64 KiB chunk cannot fail");
        self.output.write_all(&nonce)?;
        self.output.write_all(&sealed)?;
        self.index += 1;
        self.chunk.clear();
        Ok(())
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(CHUNK_LEN - self.chunk.len());
        self.chunk.extend_from_slice(&buf[..n]);
        if self.chunk.len() == CHUNK_LEN {
            self.seal(false)?;
        }
        Ok(n)
    }

    /// Passes on whole chunks only; the rest waits for more data.
    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

/// Decrypts `input` to `output`. Returns the number of plaintext bytes.
///
/// Plaintext is streamed out chunk by chunk as each chunk authenticates; on an
/// error, `output` may hold a verified prefix and must be discarded.
pub(crate) fn decrypt(
    content_key: &[u8; 32],
    mut input: impl Read,
    mut output: impl Write,
) -> Result<u64> {
    let mut header = [0u8; HEADER_LEN];
    if read_full(&mut input, &mut header)? != HEADER_LEN {
        return Err(Error::Corrupt("file is shorter than its header".into()));
    }
    let (header_nonce, file_key) = open_header(content_key, &header)?;
    let chunk_cipher = cipher(&file_key);

    let mut buf = vec![0u8; SEALED_CHUNK_LEN];
    let mut total = 0u64;
    for index in 0u64.. {
        let len = read_full(&mut input, &mut buf)?;
        if len < CHUNK_OVERHEAD {
            return Err(Error::Integrity("file is truncated".into()));
        }
        let last = len < SEALED_CHUNK_LEN;
        let (nonce, sealed) = buf[..len].split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
        let plain = Zeroizing::new(
            chunk_cipher
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: sealed,
                        aad: &chunk_aad(&header_nonce, index, last),
                    },
                )
                .map_err(|_| Error::Integrity(format!("chunk {index}")))?,
        );
        output.write_all(&plain)?;
        total += plain.len() as u64;
        if last {
            if read_full(&mut input, &mut [0u8; 1])? != 0 {
                return Err(Error::Integrity("data after the final chunk".into()));
            }
            break;
        }
    }
    output.flush()?;
    Ok(total)
}

/// A header for a new file with a random file key. Returns `(header bytes,
/// header nonce, file key)`.
fn new_header(
    content_key: &[u8; 32],
) -> Result<([u8; HEADER_LEN], [u8; NONCE_LEN], SecretBytes<FILE_KEY_LEN>)> {
    let mut file_key = SecretBytes::<FILE_KEY_LEN>::zeroed();
    random_fill(&mut file_key[..])?;
    let mut header_nonce = [0u8; NONCE_LEN];
    random_fill(&mut header_nonce)?;
    let wrapped = cipher(content_key)
        .encrypt(
            &Nonce::from(header_nonce),
            Payload {
                msg: &file_key[..],
                aad: &header_aad(),
            },
        )
        .expect("AES-GCM encryption of a key cannot fail");
    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(MAGIC);
    header[4] = VERSION;
    header[5..5 + NONCE_LEN].copy_from_slice(&header_nonce);
    header[5 + NONCE_LEN..].copy_from_slice(&wrapped);
    Ok((header, header_nonce, file_key))
}

/// Checks a file header and unwraps its file key. Returns `(header nonce, file key)`.
fn open_header(
    content_key: &[u8; 32],
    header: &[u8; HEADER_LEN],
) -> Result<([u8; NONCE_LEN], SecretBytes<FILE_KEY_LEN>)> {
    if &header[..4] != MAGIC {
        return Err(Error::Corrupt("not a file_locker file".into()));
    }
    if header[4] != VERSION {
        return Err(Error::UnsupportedVersion(header[4].into()));
    }
    let header_nonce: [u8; NONCE_LEN] = header[5..5 + NONCE_LEN].try_into().expect("fixed slice");
    let unwrapped = Zeroizing::new(
        cipher(content_key)
            .decrypt(
                &Nonce::from(header_nonce),
                Payload {
                    msg: &header[5 + NONCE_LEN..],
                    aad: &header_aad(),
                },
            )
            .map_err(|_| Error::Integrity("file header".into()))?,
    );
    let file_key = SecretBytes::<FILE_KEY_LEN>::from_slice(&unwrapped)
        .ok_or_else(|| Error::Corrupt("file key has the wrong length".into()))?;
    Ok((header_nonce, file_key))
}

/// Size on disk of an encrypted file holding `len` plaintext bytes.
pub(crate) fn sealed_len(len: u64) -> u64 {
    let chunk = CHUNK_LEN as u64;
    HEADER_LEN as u64
        + (len / chunk) * SEALED_CHUNK_LEN as u64
        + CHUNK_OVERHEAD as u64
        + len % chunk
}

pub(crate) fn chunk_offset(index: u64) -> u64 {
    HEADER_LEN as u64 + index * SEALED_CHUNK_LEN as u64
}

/// An encrypted file opened for reads and writes at any offset, as a mounted
/// drive needs. A write re-encrypts only the chunks it touches, each with a
/// fresh nonce, and keeps the final-chunk rule, so the file is always valid
/// for whole-file decryption too.
///
/// Changing a file never puts at risk what was in it when it was last
/// flushed ([`sync`](Self::sync), which closing the file does too): after a
/// crash or power cut, each chunk is either as it was then or as written since
/// (see the `journal` module). As on any drive, this does not hold for the old
/// contents of a file that was first cut to nothing. A write that fails, such
/// as on a full disk, leaves the chunk it failed on as it was.
pub struct VaultFile {
    disk: Disk,
    header_nonce: [u8; NONCE_LEN],
    cipher: Aes256Gcm,
    len: u64,
    /// The length at the last flush, while there is anything worth protecting:
    /// not for a new or emptied file.
    base: Option<u64>,
    /// The base is known to be on disk (false for a file just opened: it may
    /// have been written moments ago).
    base_flushed: bool,
    /// Changed since the last flush.
    dirty: bool,
    /// A failed write could not be undone. Only the journal, which stays for
    /// the next time the file is opened, can put things right.
    broken: bool,
    journal_dir: PathBuf,
    journal: Option<Journal>,
    read_only: bool,
}

impl VaultFile {
    /// Creates an empty encrypted file at `path` and keeps it open.
    ///
    /// Written under a temporary name and renamed into place, so `path` never
    /// holds a partial header. Keeping the handle avoids a reopen, which
    /// antivirus scanners make slow for new, random-looking files.
    pub(crate) fn create(content_key: &[u8; 32], path: &Path, journal_dir: &Path) -> Result<Self> {
        let tmp = temp_path_beside(path)?;
        let result = (|| {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            let (header, header_nonce, file_key) = new_header(content_key)?;
            let cipher = cipher(&file_key);
            let mut start = header.to_vec();
            start.extend(seal_chunk(&cipher, &header_nonce, 0, true, &[])?);
            let disk = Disk::new(file, path);
            disk.write_at(0, &start)?;
            // The handle stays valid across the rename (std opens files with
            // delete sharing).
            std::fs::rename(&tmp, path)?;
            Ok(Self {
                disk,
                header_nonce,
                cipher,
                len: 0,
                base: None,
                base_flushed: false,
                dirty: true,
                broken: false,
                journal_dir: journal_dir.into(),
                journal: None,
                read_only: false,
            })
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    /// Opens a file, first repairing it if a crash interrupted a change to it.
    pub(crate) fn open(content_key: &[u8; 32], path: &Path, journal_dir: &Path) -> Result<Self> {
        let file = match OpenOptions::new().read(true).write(true).open(path) {
            Ok(file) => file,
            // A read-only vault (e.g. on write-protected media) still opens for reading.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => File::open(path)?,
            Err(e) => return Err(e.into()),
        };
        Self::open_with(content_key, path, Some(journal_dir), file)
    }

    /// Opens a file only for reading. Nothing on the disk changes: an
    /// interrupted change is not repaired.
    pub(crate) fn open_read_only(content_key: &[u8; 32], path: &Path) -> Result<Self> {
        Self::open_with(content_key, path, None, File::open(path)?)
    }

    fn open_with(
        content_key: &[u8; 32],
        path: &Path,
        journal_dir: Option<&Path>,
        file: File,
    ) -> Result<Self> {
        let disk = Disk::new(file, path);
        let impossible = || Error::Corrupt("file has an impossible size".into());
        if disk.len()? < HEADER_LEN as u64 {
            return Err(impossible());
        }
        let mut header = [0u8; HEADER_LEN];
        disk.read_at(0, &mut header)?;
        let (header_nonce, file_key) = open_header(content_key, &header)?;
        let cipher = cipher(&file_key);
        if let Some(journal_dir) = journal_dir {
            if journal::path_for(journal_dir, &header_nonce).exists() {
                journal::recover(journal_dir, &disk, &cipher, &header_nonce)?;
            }
        }
        let len = plaintext_len(disk.len()?).ok_or_else(impossible)?;
        Ok(Self {
            disk,
            header_nonce,
            cipher,
            len,
            base: (len > 0).then_some(len),
            base_flushed: false,
            dirty: false,
            broken: false,
            journal_dir: journal_dir.map(Path::to_path_buf).unwrap_or_default(),
            journal: None,
            read_only: journal_dir.is_none(),
        })
    }

    /// The random ID in a file's header, which names its journal.
    pub(crate) fn header_nonce(path: &Path) -> Result<[u8; NONCE_LEN]> {
        let mut start = [0u8; 5 + NONCE_LEN];
        File::open(path)?.read_exact(&mut start)?;
        Ok(start[5..].try_into().expect("fixed slice"))
    }

    /// Plaintext length.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Reads up to `buf.len()` bytes at `offset`; returns 0 at or past the end.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let end = self.len.min(offset + buf.len() as u64);
        let chunk = CHUNK_LEN as u64;
        let mut pos = offset;
        while pos < end {
            let index = pos / chunk;
            let chunk_start = index * chunk;
            let plain = self.decrypt_chunk(index, &self.read_sealed(index)?)?;
            let from = (pos - chunk_start) as usize;
            let to = ((end - chunk_start) as usize).min(plain.len());
            let at = (pos - offset) as usize;
            buf[at..at + (to - from)].copy_from_slice(&plain[from..to]);
            pos = chunk_start + to as u64;
        }
        Ok((end - offset) as usize)
    }

    /// Writes `data` at `offset`, extending the file (with zeros for any gap) if needed.
    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|&end| end <= MAX_LEN)
            .ok_or(TOO_LONG)?;
        self.change(|file| file.update(offset, data, file.len.max(end)))
    }

    /// Truncates or zero-extends the file to `new_len` bytes.
    pub fn set_len(&mut self, new_len: u64) -> Result<()> {
        if new_len > MAX_LEN {
            return Err(TOO_LONG);
        }
        match new_len.cmp(&self.len) {
            Ordering::Equal => Ok(()),
            Ordering::Greater => self.change(|file| file.update(file.len, &[], new_len)),
            Ordering::Less => self.change(|file| file.shrink(new_len)),
        }
    }

    /// Returns once all changes are safely on disk. Cheap if there are none.
    pub fn sync(&mut self) -> Result<()> {
        self.check_usable()?;
        if !self.dirty {
            return Ok(());
        }
        self.disk.sync()?;
        self.dirty = false;
        self.base = (self.len > 0).then_some(self.len);
        self.base_flushed = true;
        match &mut self.journal {
            Some(journal) if journal.active() => journal.reset(),
            _ => Ok(()),
        }
    }

    /// Closes a file that is about to be deleted, without flushing it.
    pub fn discard(mut self) {
        self.dirty = false;
    }

    fn check_usable(&self) -> Result<()> {
        if self.broken {
            return Err(Error::Io(io::Error::other(
                "an earlier write failed; close the file and open it again",
            )));
        }
        Ok(())
    }

    fn change(&mut self, change: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        self.check_usable()?;
        change(self)?;
        if self
            .journal
            .as_ref()
            .is_some_and(|j| j.active() && j.is_due())
        {
            self.sync()?;
        }
        Ok(())
    }

    /// Makes sure the chunks `first..=last` can be brought back after a crash,
    /// as they were at the last flush. Call before changing them.
    fn protect(&mut self, first: u64, last: u64, new_len: u64) -> Result<()> {
        let Some(base) = self.base else {
            return Ok(());
        };
        if !self.base_flushed {
            self.disk.sync()?;
            self.base_flushed = true;
        }
        let journal = match &mut self.journal {
            Some(journal) => journal,
            none => none.insert(Journal::create(&self.journal_dir, self.header_nonce)?),
        };
        if !journal.active() {
            journal.begin(&self.cipher, base)?;
        }
        if new_len != self.len {
            journal.note_lengths(&self.cipher, self.len, new_len)?;
        }
        journal.save(&self.cipher, &self.disk, first, last)
    }

    /// Writes `data` at `offset` and makes the file `new_len` bytes long (at
    /// least `offset + data.len()` and the current length), re-encrypting only
    /// affected chunks.
    fn update(&mut self, offset: u64, data: &[u8], new_len: u64) -> Result<()> {
        let old_len = self.len;
        let chunk = CHUNK_LEN as u64;
        let grows = new_len > old_len;
        // From the first chunk that changes, through the new final chunk if
        // the file grows, else through the last chunk written.
        let first = offset.min(old_len) / chunk;
        let last = if grows {
            new_len / chunk
        } else {
            (offset + data.len() as u64 - 1) / chunk
        };
        let old_last = old_len / chunk;

        self.protect(first, last.min(old_last), new_len)?;
        self.dirty = true;
        if grows {
            // Claims the disk space up front: if there is not enough, nothing
            // has changed yet.
            if let Err(e) = self.disk.set_len(sealed_len(new_len)) {
                self.undo(|file| file.disk.set_len(sealed_len(old_len)));
                return Err(e.into());
            }
        }
        // New chunks first, then the old final one: that single write turns
        // the longer file into the valid one.
        for index in (old_last + 1..=last).chain((first..=last.min(old_last)).rev()) {
            if let Err(e) = self.update_chunk(index, offset, data, new_len) {
                if grows && index >= old_last {
                    self.undo(|file| file.disk.set_len(sealed_len(old_len)));
                } else {
                    self.len = new_len;
                }
                return Err(e);
            }
        }
        self.len = new_len;
        Ok(())
    }

    /// Re-encrypts chunk `index` of the updated file, or leaves it as it was.
    fn update_chunk(&mut self, index: u64, offset: u64, data: &[u8], new_len: u64) -> Result<()> {
        let chunk = CHUNK_LEN as u64;
        let chunk_start = index * chunk;
        let chunk_len = (new_len - chunk_start).min(chunk) as usize;
        let old = if index <= self.len / chunk {
            Some(self.read_sealed(index)?)
        } else {
            None
        };
        let mut plain = match &old {
            Some(old) => self.decrypt_chunk(index, old)?,
            None => Zeroizing::new(Vec::with_capacity(CHUNK_LEN)),
        };
        plain.resize(chunk_len, 0);
        let lo = offset.max(chunk_start);
        let hi = (offset + data.len() as u64).min(chunk_start + chunk_len as u64);
        if lo < hi {
            plain[(lo - chunk_start) as usize..(hi - chunk_start) as usize]
                .copy_from_slice(&data[(lo - offset) as usize..(hi - offset) as usize]);
        }
        let result = self.write_chunk(index, &plain, index == new_len / chunk);
        if let (Err(_), Some(old)) = (&result, &old) {
            self.undo(|file| file.disk.write_at(chunk_offset(index), old));
        }
        result
    }

    fn shrink(&mut self, new_len: u64) -> Result<()> {
        let old_len = self.len;
        let chunk = CHUNK_LEN as u64;
        let index = new_len / chunk;
        if new_len > 0 {
            self.protect(index, index, new_len)?;
        } else if let Some(journal) = self.journal.as_mut().filter(|j| j.active()) {
            journal.note_lengths(&self.cipher, old_len, 0)?;
        }
        let old = self.read_sealed(index)?;
        // Emptying a file does not need its old contents, so it works even if
        // they are damaged.
        let mut plain = if new_len == 0 {
            Zeroizing::new(Vec::new())
        } else {
            self.decrypt_chunk(index, &old)?
        };
        plain.truncate((new_len % chunk) as usize);
        self.dirty = true;
        let result = (|| {
            self.write_chunk(index, &plain, true)?;
            if self.base.is_some() && new_len > 0 {
                // The new final chunk must be on disk before the rest is cut
                // off, and the cut before the journal is emptied (below).
                self.disk.sync()?;
            }
            Ok(self.disk.set_len(sealed_len(new_len))?)
        })();
        if result.is_err() {
            self.undo(|file| {
                file.disk.write_at(chunk_offset(index), &old)?;
                file.disk.set_len(sealed_len(old_len))
            });
            return result;
        }
        self.len = new_len;
        if new_len > 0 {
            return match self.base {
                Some(_) => self.sync(),
                None => Ok(()),
            };
        }
        // Nothing left to protect until the next flush.
        self.base = None;
        match &mut self.journal {
            Some(journal) if journal.active() => journal.reset(),
            _ => Ok(()),
        }
    }

    /// Puts back what a failed write may have changed.
    fn undo(&mut self, undo: impl FnOnce(&Self) -> io::Result<()>) {
        if undo(self).is_err() {
            self.broken = true;
        }
    }

    /// The encrypted bytes of chunk `index`.
    fn read_sealed(&self, index: u64) -> Result<Vec<u8>> {
        let mut sealed = vec![0u8; sealed_chunk_len(self.len, index)];
        self.disk
            .read_at(chunk_offset(index), &mut sealed)
            .map_err(|e| match e.kind() {
                io::ErrorKind::UnexpectedEof => Error::Integrity("file is truncated".into()),
                _ => e.into(),
            })?;
        Ok(sealed)
    }

    fn decrypt_chunk(&self, index: u64, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let last = index == self.len / CHUNK_LEN as u64;
        let decrypted = open_chunk(&self.cipher, &self.header_nonce, index, last, sealed)?;
        // Full capacity up front, so resizing later never reallocates and
        // leaves an unwiped copy behind.
        let mut plain = Zeroizing::new(Vec::with_capacity(CHUNK_LEN));
        plain.extend_from_slice(&decrypted);
        Ok(plain)
    }

    fn write_chunk(&self, index: u64, plain: &[u8], last: bool) -> Result<()> {
        let sealed = seal_chunk(&self.cipher, &self.header_nonce, index, last, plain)?;
        Ok(self.disk.write_at(chunk_offset(index), &sealed)?)
    }
}

impl Drop for VaultFile {
    /// Flushes, so that a closed file is a safe one. Callers that want to know
    /// about a failure call [`sync`](Self::sync) first.
    fn drop(&mut self) {
        let clean = self.sync().is_ok();
        if let Some(journal) = self.journal.take() {
            if clean {
                journal.delete();
            }
        }
    }
}

/// Size on disk of chunk `index` in a file holding `len` plaintext bytes.
pub(crate) fn sealed_chunk_len(len: u64, index: u64) -> usize {
    if index == len / CHUNK_LEN as u64 {
        (len % CHUNK_LEN as u64) as usize + CHUNK_OVERHEAD
    } else {
        SEALED_CHUNK_LEN
    }
}

/// Encrypts one chunk under a fresh random nonce.
pub(crate) fn seal_chunk(
    cipher: &Aes256Gcm,
    header_nonce: &[u8; NONCE_LEN],
    index: u64,
    last: bool,
    plain: &[u8],
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    random_fill(&mut nonce)?;
    let sealed = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain,
                aad: &chunk_aad(header_nonce, index, last),
            },
        )
        .expect("AES-GCM encryption of a 64 KiB chunk cannot fail");
    let mut out = Vec::with_capacity(NONCE_LEN + sealed.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Authenticates and decrypts one chunk.
pub(crate) fn open_chunk(
    cipher: &Aes256Gcm,
    header_nonce: &[u8; NONCE_LEN],
    index: u64,
    last: bool,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
    cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: body,
                aad: &chunk_aad(header_nonce, index, last),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Integrity(format!("chunk {index}")))
}

fn cipher(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key).expect("32-byte key")
}

fn header_aad() -> [u8; 5] {
    [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION]
}

fn chunk_aad(header_nonce: &[u8; NONCE_LEN], index: u64, last: bool) -> [u8; NONCE_LEN + 9] {
    let mut aad = [0u8; NONCE_LEN + 9];
    aad[..NONCE_LEN].copy_from_slice(header_nonce);
    aad[NONCE_LEN..NONCE_LEN + 8].copy_from_slice(&index.to_be_bytes());
    aad[NONCE_LEN + 8] = u8::from(last);
    aad
}

/// Reads until `buf` is full or the input ends. Returns the bytes read.
pub(crate) fn read_full(input: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match input.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    fn sample(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn seal(data: &[u8]) -> Vec<u8> {
        let mut sealed = Vec::new();
        encrypt(&KEY, data, &mut sealed).unwrap();
        sealed
    }

    fn open(sealed: &[u8]) -> Result<Vec<u8>> {
        let mut plain = Vec::new();
        decrypt(&KEY, sealed, &mut plain)?;
        Ok(plain)
    }

    #[test]
    fn round_trips_boundary_sizes() {
        for len in [
            0,
            1,
            CHUNK_LEN - 1,
            CHUNK_LEN,
            CHUNK_LEN + 1,
            3 * CHUNK_LEN,
            3 * CHUNK_LEN + 17,
        ] {
            let data = sample(len);
            let sealed = seal(&data);
            assert_eq!(
                plaintext_len(sealed.len() as u64),
                Some(len as u64),
                "len {len}"
            );
            assert_eq!(open(&sealed).unwrap(), data, "len {len}");
        }
    }

    #[test]
    fn same_plaintext_encrypts_differently() {
        assert_ne!(seal(b"hello"), seal(b"hello"));
    }

    #[test]
    fn detects_tampering() {
        let sealed = seal(&sample(2 * CHUNK_LEN + 500));
        let integrity = |data: &[u8]| matches!(open(data), Err(Error::Integrity(_)));

        let mut flipped = sealed.clone();
        flipped[HEADER_LEN + 100] ^= 1;
        assert!(integrity(&flipped), "bit flip");

        assert!(integrity(&sealed[..sealed.len() - 5]), "short final chunk");
        assert!(
            integrity(&sealed[..HEADER_LEN + 2 * SEALED_CHUNK_LEN]),
            "final chunk removed"
        );

        let mut swapped = sealed.clone();
        let (a, b) = (HEADER_LEN, HEADER_LEN + SEALED_CHUNK_LEN);
        let first = swapped[a..b].to_vec();
        swapped.copy_within(b..b + SEALED_CHUNK_LEN, a);
        swapped[b..b + SEALED_CHUNK_LEN].copy_from_slice(&first);
        assert!(integrity(&swapped), "chunks swapped");

        let mut extended = sealed.clone();
        extended.push(0);
        assert!(integrity(&extended), "byte appended");

        let mut wrong_key = Vec::new();
        assert!(matches!(
            decrypt(&[8; 32], &sealed[..], &mut wrong_key),
            Err(Error::Integrity(_))
        ));
    }

    #[test]
    fn rejects_foreign_files() {
        assert!(matches!(
            open(b"not a vault file at all, just some text here.........................."),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(open(b"FLK"), Err(Error::Corrupt(_))));
    }

    /// Deterministic xorshift, so failures reproduce.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }

        /// Offsets clustered around chunk boundaries, where bugs live.
        fn offset(&mut self, len: u64) -> u64 {
            let chunk = CHUNK_LEN as u64;
            match self.below(3) {
                0 => self.below(len + chunk),
                1 => (self.below(len / chunk + 2) * chunk).saturating_sub(self.below(3)),
                _ => self.below(len / chunk + 2) * chunk + self.below(3),
            }
        }
    }

    fn new_vault_file(dir: &Path, initial: &[u8]) -> (std::path::PathBuf, VaultFile) {
        let path = dir.join("file.flk");
        let mut sealed = Vec::new();
        encrypt(&KEY, initial, &mut sealed).unwrap();
        std::fs::write(&path, sealed).unwrap();
        let file = VaultFile::open(&KEY, &path, &path.with_file_name("journal")).unwrap();
        (path, file)
    }

    fn assert_matches_model(path: &Path, file: &mut VaultFile, model: &[u8]) {
        assert_eq!(file.len(), model.len() as u64);
        let mut all = vec![0u8; model.len() + 10];
        assert_eq!(file.read_at(0, &mut all).unwrap(), model.len());
        assert_eq!(&all[..model.len()], model);
        // The file on disk must stay valid for whole-file decryption.
        assert_eq!(open(&std::fs::read(path).unwrap()).unwrap(), model);
    }

    #[test]
    fn random_access_matches_a_plain_model() {
        let tmp = tempfile::tempdir().unwrap();
        let initial = sample(CHUNK_LEN + 300);
        let (path, mut file) = new_vault_file(tmp.path(), &initial);
        let mut model = initial;
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);

        for step in 0..400 {
            let len = model.len() as u64;
            match rng.below(10) {
                0..=4 => {
                    let offset = rng.offset(len);
                    let size = match rng.below(4) {
                        0 => rng.below(16),
                        1 => CHUNK_LEN as u64,
                        _ => rng.below(3 * CHUNK_LEN as u64),
                    } as usize;
                    let data: Vec<u8> = (0..size).map(|_| rng.next() as u8).collect();
                    file.write_at(offset, &data).unwrap();
                    // A zero-length write is a no-op, even past the end.
                    if !data.is_empty() {
                        let end = offset as usize + size;
                        if model.len() < end {
                            model.resize(end, 0);
                        }
                        model[offset as usize..end].copy_from_slice(&data);
                    }
                }
                5 | 6 => {
                    let new_len = rng.offset(len).min(5 * CHUNK_LEN as u64);
                    file.set_len(new_len).unwrap();
                    model.resize(new_len as usize, 0);
                }
                _ => {
                    let offset = rng.offset(len);
                    let mut buf = vec![0xEEu8; rng.below(2 * CHUNK_LEN as u64) as usize];
                    let n = file.read_at(offset, &mut buf).unwrap();
                    let expected = model.get(offset as usize..).unwrap_or(&[]);
                    let expected = &expected[..expected.len().min(buf.len())];
                    assert_eq!(&buf[..n], expected, "step {step}: read at {offset}");
                }
            }
            if step % 25 == 0 {
                assert_matches_model(&path, &mut file, &model);
            }
        }
        assert_matches_model(&path, &mut file, &model);

        // Reopening sees the same contents.
        let mut reopened = VaultFile::open(&KEY, &path, &path.with_file_name("journal")).unwrap();
        assert_matches_model(&path, &mut reopened, &model);
    }

    #[test]
    fn random_access_edge_cases() {
        let tmp = tempfile::tempdir().unwrap();
        let (path, mut file) = new_vault_file(tmp.path(), b"");
        let chunk = CHUNK_LEN as u64;

        // Grow to exactly one chunk: the final chunk becomes an empty one.
        file.set_len(chunk).unwrap();
        assert_matches_model(&path, &mut file, &vec![0; CHUNK_LEN]);
        // Write far past the end: the gap reads as zeros.
        file.write_at(3 * chunk + 5, b"tail").unwrap();
        let mut model = vec![0u8; 3 * CHUNK_LEN + 9];
        model[3 * CHUNK_LEN + 5..].copy_from_slice(b"tail");
        assert_matches_model(&path, &mut file, &model);
        // Shrink to a chunk boundary, then to nothing.
        file.set_len(2 * chunk).unwrap();
        assert_matches_model(&path, &mut file, &vec![0; 2 * CHUNK_LEN]);
        file.set_len(0).unwrap();
        assert_matches_model(&path, &mut file, &[]);
        assert_eq!(file.read_at(0, &mut [0; 8]).unwrap(), 0);
        assert_eq!(file.read_at(100, &mut [0; 8]).unwrap(), 0);
    }

    #[test]
    fn random_access_detects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let (path, _) = new_vault_file(tmp.path(), &sample(3 * CHUNK_LEN));
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[HEADER_LEN + SEALED_CHUNK_LEN + 40] ^= 1;
        std::fs::write(&path, bytes).unwrap();

        let mut file = VaultFile::open(&KEY, &path, &path.with_file_name("journal")).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(file.read_at(0, &mut buf).unwrap(), 16);
        assert!(matches!(
            file.read_at(CHUNK_LEN as u64 + 1, &mut buf),
            Err(Error::Integrity(_))
        ));
        assert!(matches!(
            file.write_at(CHUNK_LEN as u64 + 1, b"x"),
            Err(Error::Integrity(_))
        ));
    }
}
