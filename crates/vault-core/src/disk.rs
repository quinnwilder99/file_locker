//! The few disk operations encrypted files are changed with. Everything that
//! matters for surviving a crash goes through here, so that tests can record
//! the operations, replay any interrupted subset of them, and make any one fail.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub(crate) struct Disk {
    file: File,
    #[cfg(test)]
    path: std::path::PathBuf,
}

impl Disk {
    pub(crate) fn new(file: File, path: &Path) -> Self {
        #[cfg(not(test))]
        let _ = path;
        Self {
            file,
            #[cfg(test)]
            path: path.into(),
        }
    }

    /// Creates a journal file, which must not exist. While it is open, other
    /// processes may read it but not write to it: that marks it as in use.
    pub(crate) fn create_exclusive(path: &Path) -> io::Result<Self> {
        #[cfg(test)]
        trace::record(|| trace::Op::Create(path.into()))?;
        let file = exclusive().create_new(true).open(path)?;
        Ok(Self::new(file, path))
    }

    /// Opens a journal file left behind. Fails if another process uses it.
    pub(crate) fn open_exclusive(path: &Path) -> io::Result<Self> {
        Ok(Self::new(exclusive().open(path)?, path))
    }

    pub(crate) fn len(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }

    pub(crate) fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut file = &self.file;
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)
    }

    pub(crate) fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut file = &self.file;
        file.seek(SeekFrom::Start(offset))?;
        #[cfg(test)]
        if let Err(e) = trace::record(|| trace::Op::Write(self.path.clone(), offset, data.into())) {
            // A failing write may still have written something.
            file.write_all(&data[..data.len() / 2])?;
            return Err(e);
        }
        file.write_all(data)
    }

    pub(crate) fn set_len(&self, len: u64) -> io::Result<()> {
        #[cfg(test)]
        trace::record(|| trace::Op::SetLen(self.path.clone(), len))?;
        self.file.set_len(len)
    }

    /// Returns once everything written so far is on the disk itself.
    pub(crate) fn sync(&self) -> io::Result<()> {
        self.file.sync_all()?;
        #[cfg(test)]
        trace::record(|| trace::Op::Sync(self.path.clone()))?;
        Ok(())
    }
}

pub(crate) fn remove(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    trace::record(|| trace::Op::Remove(path.into()))?;
    fs::remove_file(path)
}

fn exclusive() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        options.share_mode(FILE_SHARE_READ);
    }
    options
}

#[cfg(test)]
pub(crate) mod trace {
    use std::cell::RefCell;
    use std::io;
    use std::path::PathBuf;

    #[derive(Clone, Debug)]
    pub(crate) enum Op {
        Create(PathBuf),
        Write(PathBuf, u64, Vec<u8>),
        SetLen(PathBuf, u64),
        Sync(PathBuf),
        Remove(PathBuf),
    }

    #[derive(Default)]
    struct Trace {
        ops: Vec<Op>,
        fail_at: Option<usize>,
    }

    thread_local! {
        static TRACE: RefCell<Option<Trace>> = const { RefCell::new(None) };
    }

    /// Starts recording this thread's operations; number `fail_at` fails.
    pub(crate) fn start(fail_at: Option<usize>) {
        TRACE.with(|t| {
            *t.borrow_mut() = Some(Trace {
                ops: Vec::new(),
                fail_at,
            })
        });
    }

    pub(crate) fn count() -> usize {
        TRACE.with(|t| t.borrow().as_ref().map_or(0, |t| t.ops.len()))
    }

    pub(crate) fn stop() -> Vec<Op> {
        TRACE.with(|t| t.borrow_mut().take().map(|t| t.ops).unwrap_or_default())
    }

    pub(super) fn record(op: impl FnOnce() -> Op) -> io::Result<()> {
        TRACE.with(|t| {
            let mut t = t.borrow_mut();
            let Some(trace) = t.as_mut() else {
                return Ok(());
            };
            trace.ops.push(op());
            if trace.fail_at == Some(trace.ops.len() - 1) {
                return Err(io::ErrorKind::StorageFull.into());
            }
            Ok(())
        })
    }
}
