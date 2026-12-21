//! Crash safety for files that are changed in place.
//!
//! Before a chunk that is safely on disk is overwritten for the first time, its
//! old encrypted bytes are saved in a journal and flushed to disk. Once the
//! file itself has been flushed, the journal is emptied. If a crash, a power cut
//! or an unplugged drive interrupts that, the journal is still there when the
//! file is next opened, and every chunk has at least one intact version: the
//! new one in the file, or the old one in the journal.
//!
//! Journals live in `<vault>/journal/<header nonce>.flj`. The header nonce
//! identifies a file for life, so renaming the file does not matter. They hold
//! ciphertext only, and every record is authenticated with the file's key.
//!
//! ```text
//! head    = "FLKJ" | version (1) | epoch (16) | base length (u64) | seal (28)
//! lengths = previous length (u64) | next length (u64) | seal (28)
//! record  = chunk index (u64) | seal (28) | the chunk as it was in the file
//! ```
//! A seal is an AES-GCM nonce and tag over the epoch and the fields beside it.
//! The epoch is new each time the journal is reused, so old records never count.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::content::{
    chunk_offset, open_chunk, plaintext_len, seal_chunk, sealed_chunk_len, sealed_len, CHUNK_LEN,
    CHUNK_OVERHEAD, NONCE_LEN,
};
use crate::disk::{self, Disk};
use crate::{hex, random_fill, Error, Result};

pub(crate) const JOURNAL_DIR: &str = "journal";
pub(crate) const JOURNAL_SUFFIX: &str = ".flj";

const MAGIC: &[u8; 4] = b"FLKJ";
const VERSION: u8 = 1;
const EPOCH_LEN: usize = 16;
const SEAL_LEN: usize = CHUNK_OVERHEAD;
const HEAD_LEN: usize = 4 + 1 + EPOCH_LEN + 8 + SEAL_LEN;
const LENGTHS_LEN: usize = 16 + SEAL_LEN;
const RECORDS_AT: u64 = (HEAD_LEN + LENGTHS_LEN) as u64;
const RECORD_HEAD_LEN: usize = 8 + SEAL_LEN;

/// Chunks saved ahead, at most, when a file is rewritten front to back: one
/// flush then covers many chunks.
const MAX_AHEAD: u64 = 64;

pub(crate) struct Journal {
    disk: Disk,
    path: PathBuf,
    header_nonce: [u8; NONCE_LEN],
    epoch: [u8; EPOCH_LEN],
    /// Length of the file when it was last flushed.
    base_len: u64,
    saved: HashSet<u64>,
    /// Where the next record goes.
    end: u64,
    /// The chunk after the last run saved, and how many were saved in it.
    next_run: u64,
    run: u64,
    started: Instant,
    active: bool,
}

pub(crate) fn path_for(dir: &Path, header_nonce: &[u8; NONCE_LEN]) -> PathBuf {
    dir.join(format!("{}{JOURNAL_SUFFIX}", hex(header_nonce)))
}

impl Journal {
    pub(crate) fn create(dir: &Path, header_nonce: [u8; NONCE_LEN]) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let path = path_for(dir, &header_nonce);
        Ok(Self {
            disk: Disk::create_exclusive(&path)?,
            path,
            header_nonce,
            epoch: [0; EPOCH_LEN],
            base_len: 0,
            saved: HashSet::new(),
            end: RECORDS_AT,
            next_run: 0,
            run: 1,
            started: Instant::now(),
            active: false,
        })
    }

    pub(crate) fn active(&self) -> bool {
        self.active
    }

    /// Starts protecting a file that is `base_len` bytes long and flushed.
    pub(crate) fn begin(&mut self, cipher: &Aes256Gcm, base_len: u64) -> Result<()> {
        random_fill(&mut self.epoch)?;
        self.base_len = base_len;
        self.saved.clear();
        self.end = RECORDS_AT;
        self.next_run = 0;
        self.run = 1;
        self.started = Instant::now();
        let base = base_len.to_be_bytes();
        let mut head = Vec::with_capacity(RECORDS_AT as usize);
        head.extend_from_slice(MAGIC);
        head.push(VERSION);
        head.extend_from_slice(&self.epoch);
        head.extend_from_slice(&base);
        head.extend(self.seal(cipher, b"base", &base)?);
        head.resize(RECORDS_AT as usize, 0); // no lengths yet
        self.disk.write_at(0, &head)?;
        self.active = true;
        Ok(())
    }

    /// Notes a change of length that is about to happen. Not flushed on its
    /// own: it is only one more hint for recovery.
    pub(crate) fn note_lengths(&mut self, cipher: &Aes256Gcm, old: u64, new: u64) -> Result<()> {
        let mut lengths = [old.to_be_bytes(), new.to_be_bytes()].concat();
        lengths.extend(self.seal(cipher, b"lengths", &lengths)?);
        Ok(self.disk.write_at(HEAD_LEN as u64, &lengths)?)
    }

    /// Saves the chunks `first..=last` of `file` that this epoch has not
    /// touched yet, and flushes them. Must return before they are overwritten.
    pub(crate) fn save(
        &mut self,
        cipher: &Aes256Gcm,
        file: &Disk,
        first: u64,
        last: u64,
    ) -> Result<()> {
        let base_last = self.base_len / CHUNK_LEN as u64;
        let last = last.min(base_last);
        if (first..=last).all(|i| self.saved.contains(&i)) {
            return Ok(());
        }
        let mut until = last;
        if self.next_run > 0 && (first..=last).contains(&self.next_run) {
            self.run = (self.run * 2).min(MAX_AHEAD);
            until = last.max(first + self.run - 1).min(base_last);
        } else {
            self.run = 1;
        }
        let mut added = Vec::new();
        for index in first..=until {
            if self.saved.contains(&index) {
                continue;
            }
            let mut chunk = vec![0u8; sealed_chunk_len(self.base_len, index)];
            file.read_at(chunk_offset(index), &mut chunk)?;
            let index_bytes = index.to_be_bytes();
            let mut record = Vec::with_capacity(RECORD_HEAD_LEN + chunk.len());
            record.extend_from_slice(&index_bytes);
            record.extend(self.seal(cipher, &index_bytes, &chunk)?);
            record.extend_from_slice(&chunk);
            self.disk.write_at(self.end, &record)?;
            self.end += record.len() as u64;
            added.push(index);
        }
        self.disk.sync()?;
        self.saved.extend(added);
        self.next_run = until + 1;
        Ok(())
    }

    /// Whether it is time to flush the file and start over, to bound both the
    /// journal's size and what a power cut can undo.
    pub(crate) fn is_due(&self) -> bool {
        self.saved.len() >= 1024 || self.started.elapsed().as_secs() >= 30
    }

    /// Empties the journal: the file has been flushed, or emptied.
    pub(crate) fn reset(&mut self) -> Result<()> {
        self.active = false;
        Ok(self.disk.set_len(0)?)
    }

    /// Closes and deletes the journal: nothing is left to protect. Leaving it
    /// behind would do no harm, so a failure is ignored.
    pub(crate) fn delete(self) {
        let Self { disk, path, .. } = self;
        drop(disk);
        let _ = disk::remove(&path);
    }

    /// AES-GCM nonce and tag authenticating `payload` for this file and epoch.
    fn seal(&self, cipher: &Aes256Gcm, kind: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        random_fill(&mut nonce)?;
        let tag = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &[],
                    aad: &seal_aad(&self.header_nonce, &self.epoch, kind, payload),
                },
            )
            .expect("AES-GCM encryption of nothing cannot fail");
        Ok([&nonce[..], &tag].concat())
    }
}

/// Always longer than a chunk's associated data, so neither passes for the other.
fn seal_aad(header_nonce: &[u8], epoch: &[u8], kind: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + payload.len());
    aad.extend_from_slice(b"file_locker/journal/v1/");
    aad.extend_from_slice(header_nonce);
    aad.extend_from_slice(epoch);
    aad.push(kind.len() as u8);
    aad.extend_from_slice(kind);
    aad.extend_from_slice(payload);
    aad
}

/// Finishes what an interrupted session left behind, if anything: makes
/// `file` whole again from its own chunks and those saved in its journal.
///
/// Can itself be interrupted and repeated. Does nothing while another process
/// is using the file's journal.
pub(crate) fn recover(
    dir: &Path,
    file: &Disk,
    cipher: &Aes256Gcm,
    header_nonce: &[u8; NONCE_LEN],
) -> Result<()> {
    let path = path_for(dir, header_nonce);
    let journal = match Disk::open_exclusive(&path) {
        Ok(journal) => journal,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        #[cfg(windows)]
        Err(e) if e.raw_os_error() == Some(32) => return Ok(()), // in use
        Err(e) => return Err(e.into()),
    };
    // Without a valid head, the file was never touched in that epoch.
    if let Some(left) = Leftover::read(&journal, file, cipher, header_nonce)? {
        left.repair()?;
    }
    drop(journal);
    Ok(disk::remove(&path)?)
}

/// A journal found when opening a file, and that file.
struct Leftover<'a> {
    journal: &'a Disk,
    file: &'a Disk,
    cipher: &'a Aes256Gcm,
    header_nonce: &'a [u8; NONCE_LEN],
    base_len: u64,
    /// Previous and next length of the last change of length.
    lengths: Option<(u64, u64)>,
    /// Chunk index → where its old bytes are in the journal.
    saved: BTreeMap<u64, u64>,
}

impl<'a> Leftover<'a> {
    fn read(
        journal: &'a Disk,
        file: &'a Disk,
        cipher: &'a Aes256Gcm,
        header_nonce: &'a [u8; NONCE_LEN],
    ) -> Result<Option<Self>> {
        let journal_len = journal.len()?;
        if journal_len < RECORDS_AT {
            return Ok(None);
        }
        let mut start = [0u8; RECORDS_AT as usize];
        journal.read_at(0, &mut start)?;
        let (head, lengths) = start.split_at(HEAD_LEN);
        let (epoch, base) = head[5..].split_at(EPOCH_LEN);
        let (base, base_seal) = base.split_at(8);
        let valid = |kind: &[u8], payload: &[u8], seal: &[u8]| {
            let (nonce, tag) = seal.split_at(NONCE_LEN);
            let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
            let aad = seal_aad(header_nonce, epoch, kind, payload);
            cipher
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: tag,
                        aad: &aad,
                    },
                )
                .is_ok()
        };
        if &head[..4] != MAGIC || !valid(b"base", base, base_seal) {
            return Ok(None);
        }
        if head[4] != VERSION {
            return Err(Error::UnsupportedVersion(head[4].into()));
        }
        let number = |bytes: &[u8]| u64::from_be_bytes(bytes.try_into().expect("8 bytes"));
        let base_len = number(base);
        let (old_new, lengths_seal) = lengths.split_at(16);
        let lengths = valid(b"lengths", old_new, lengths_seal)
            .then(|| (number(&old_new[..8]), number(&old_new[8..])));

        let mut saved = BTreeMap::new();
        let mut at = RECORDS_AT;
        while at + RECORD_HEAD_LEN as u64 <= journal_len {
            let mut record = [0u8; RECORD_HEAD_LEN];
            journal.read_at(at, &mut record)?;
            let (index_bytes, record_seal) = record.split_at(8);
            let index = number(index_bytes);
            if index > base_len / CHUNK_LEN as u64 {
                break;
            }
            let chunk_at = at + RECORD_HEAD_LEN as u64;
            let mut chunk = vec![0u8; sealed_chunk_len(base_len, index)];
            if chunk_at + chunk.len() as u64 > journal_len {
                break;
            }
            journal.read_at(chunk_at, &mut chunk)?;
            if !valid(index_bytes, &chunk, record_seal) {
                break;
            }
            saved.insert(index, chunk_at);
            at = chunk_at + chunk.len() as u64;
        }
        Ok(Some(Self {
            journal,
            file,
            cipher,
            header_nonce,
            base_len,
            lengths,
            saved,
        }))
    }

    /// Brings the file to the newest complete state there is.
    fn repair(&self) -> Result<()> {
        // The file's own size is right unless its length was just changing.
        let mut lengths: Vec<u64> = plaintext_len(self.file.len()?).into_iter().collect();
        if let Some((old, new)) = self.lengths {
            lengths.extend([new, old]);
        }
        for use_saved in [false, true] {
            for &len in &lengths {
                if self.is_complete(len, use_saved) {
                    return self.settle(len, false);
                }
            }
        }
        // The end is torn. Keep everything before the tear, unless that is
        // less than what was there at the last flush.
        let chunk = CHUNK_LEN as u64;
        let end = self.file.len()?.div_ceil(chunk);
        let base_last = self.base_len / chunk;
        let intact = (0..end)
            .find(|&i| {
                (i >= base_last || self.saved.contains_key(&i))
                    && !self.has_chunk(i, CHUNK_LEN, false, true)
            })
            .unwrap_or(end);
        if intact * chunk > self.base_len {
            return self.settle(intact * chunk, true);
        }
        if self.is_complete(self.base_len, true) {
            return self.settle(self.base_len, false);
        }
        Err(Error::Integrity(
            "a change to the file was interrupted and its journal cannot repair it".into(),
        ))
    }

    /// Chunks of a `len`-byte file that may differ from the last flush.
    fn suspects(&self, len: u64) -> impl Iterator<Item = u64> + '_ {
        let last = len / CHUNK_LEN as u64;
        let from = (self.base_len / CHUNK_LEN as u64).min(last);
        self.saved.range(..from).map(|(&i, _)| i).chain(from..=last)
    }

    fn is_complete(&self, len: u64, use_saved: bool) -> bool {
        self.suspects(len).all(|i| {
            let (plain, last) = shape(len, i);
            self.has_chunk(i, plain, last, use_saved)
        })
    }

    fn has_chunk(&self, index: u64, plain: usize, last: bool, use_saved: bool) -> bool {
        self.file_chunk_is_valid(index, plain, last)
            || use_saved && self.saved_chunk(index, plain, last).is_some()
    }

    fn file_chunk_is_valid(&self, index: u64, plain: usize, last: bool) -> bool {
        let mut sealed = vec![0u8; plain + CHUNK_OVERHEAD];
        self.file.read_at(chunk_offset(index), &mut sealed).is_ok()
            && open_chunk(self.cipher, self.header_nonce, index, last, &sealed).is_ok()
    }

    /// The saved bytes of a chunk, if they fit the role asked for. A chunk that
    /// was already damaged when it was saved goes back as it was: that damage
    /// is older, and must not cost the file's other chunks.
    fn saved_chunk(&self, index: u64, plain: usize, last: bool) -> Option<Vec<u8>> {
        let at = *self.saved.get(&index)?;
        if shape(self.base_len, index) != (plain, last) {
            return None;
        }
        let mut sealed = vec![0u8; plain + CHUNK_OVERHEAD];
        self.journal.read_at(at, &mut sealed).ok()?;
        Some(sealed)
    }

    /// Makes the file `len` bytes long, using saved chunks where its own are
    /// not intact. With `cut`, the final chunk is a new, empty one.
    fn settle(&self, len: u64, cut: bool) -> Result<()> {
        let end = len / CHUNK_LEN as u64;
        for index in self.suspects(len) {
            let (plain, last) = shape(len, index);
            if self.file_chunk_is_valid(index, plain, last) {
                continue;
            }
            let sealed = if cut && index == end {
                seal_chunk(self.cipher, self.header_nonce, index, last, &[])?
            } else {
                self.saved_chunk(index, plain, last)
                    .ok_or_else(|| Error::Integrity(format!("chunk {index}")))?
            };
            self.file.write_at(chunk_offset(index), &sealed)?;
        }
        self.file.set_len(sealed_len(len))?;
        Ok(self.file.sync()?)
    }
}

/// Plaintext size of chunk `index` in a `len`-byte file, and whether it is last.
fn shape(len: u64, index: u64) -> (usize, bool) {
    (
        sealed_chunk_len(len, index) - CHUNK_OVERHEAD,
        index == len / CHUNK_LEN as u64,
    )
}
