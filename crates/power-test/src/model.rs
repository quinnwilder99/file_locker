//! The log of a run, and what it says must be on the disk afterwards.
//!
//! The writer adds `B <n> <op>` before it starts operation `n`, and `D <n>`
//! once the operation returned, after the file was flushed (FlushFileBuffers)
//! and closed. Each line is flushed before the writer goes on, so a `D` line
//! that survived means Windows had confirmed that the data was saved.
//!
//! Two kinds of files, so that each promise is tested on its own:
//! - `e` files are only changed in place: created, written at an offset,
//!   appended to, cut short. Once confirmed, a change must survive. Only the
//!   operation under way may be lost, or half done at chunk granularity.
//! - `s` files are saved by writing a temporary file and renaming it over the
//!   old one, or deleted. A rename is atomic, but Windows does not promise that
//!   it is on the disk when it returns (on NTFS as on a plain folder), so the
//!   file may show any earlier version, or be missing if it ever was. Never a
//!   mix of two versions, and never damaged.

use std::collections::{BTreeMap, BTreeSet};

/// The first line of a log.
pub const HEADER: &str = "flk-power-test 1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Mkdir { path: String },
    New { path: String, size: u64 },
    Write { path: String, offset: u64, len: u64 },
    Trunc { path: String, len: u64 },
    Save { path: String, size: u64 },
    Delete { path: String },
}

impl Op {
    pub fn path(&self) -> &str {
        match self {
            Op::Mkdir { path }
            | Op::New { path, .. }
            | Op::Write { path, .. }
            | Op::Trunc { path, .. }
            | Op::Save { path, .. }
            | Op::Delete { path } => path,
        }
    }

    pub fn to_line(&self) -> String {
        match self {
            Op::Mkdir { path } => format!("mkdir {path}"),
            Op::New { path, size } => format!("new {path} {size}"),
            Op::Write { path, offset, len } => format!("write {path} {offset} {len}"),
            Op::Trunc { path, len } => format!("trunc {path} {len}"),
            Op::Save { path, size } => format!("save {path} {size}"),
            Op::Delete { path } => format!("delete {path}"),
        }
    }

    fn parse(words: &[&str]) -> Option<Op> {
        let num = |i: usize| words.get(i)?.parse::<u64>().ok();
        let path = words.get(1)?.to_string();
        Some(match (words[0], words.len()) {
            ("mkdir", 2) => Op::Mkdir { path },
            ("new", 3) => Op::New {
                path,
                size: num(2)?,
            },
            ("write", 4) => Op::Write {
                path,
                offset: num(2)?,
                len: num(3)?,
            },
            ("trunc", 3) => Op::Trunc { path, len: num(2)? },
            ("save", 3) => Op::Save {
                path,
                size: num(2)?,
            },
            ("delete", 2) => Op::Delete { path },
            _ => return None,
        })
    }
}

/// The temporary file a save writes first.
pub fn temp_of(path: &str) -> String {
    format!("{path}.tmp~")
}

/// The bytes operation `n` writes: the same for the writer and the checker.
pub fn content(seed: u64, n: u64, len: u64) -> Vec<u8> {
    let mut state = seed ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len as usize + 8);
    while (out.len() as u64) < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        out.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    out.truncate(len as usize);
    out
}

/// A parsed log.
#[derive(Debug)]
pub struct Log {
    /// The run's folder, relative to the root of the drive, with `/`.
    pub folder: String,
    pub seed: u64,
    /// Confirmed operations, in order.
    pub done: Vec<(u64, Op)>,
    /// The operation under way when the run stopped, if any.
    pub pending: Option<(u64, Op)>,
}

impl Log {
    pub fn header(folder: &str, seed: u64) -> String {
        format!("{HEADER} {folder} {seed}")
    }

    pub fn parse(text: &str) -> Result<Log, String> {
        let mut lines = text.lines();
        let header: Vec<&str> = lines.next().unwrap_or("").split(' ').collect();
        if header.len() != 4 || header[..2].join(" ") != HEADER {
            return Err("not a log of flk-power-test".into());
        }
        let folder = header[2].to_string();
        let seed = header[3].parse().map_err(|_| "bad seed in the log")?;
        let mut log = Log {
            folder,
            seed,
            done: Vec::new(),
            pending: None,
        };
        let all: Vec<&str> = lines.collect();
        for (i, line) in all.iter().enumerate() {
            let words: Vec<&str> = line.split(' ').collect();
            let last = i + 1 == all.len();
            let parsed = match words.as_slice() {
                ["B", n, rest @ ..] if !rest.is_empty() => {
                    n.parse::<u64>().ok().zip(Op::parse(rest)).map(|(n, op)| {
                        if let Some(earlier) = log.pending.replace((n, op)) {
                            Err(format!("operation {} has no end", earlier.0))
                        } else {
                            Ok(())
                        }
                    })
                }
                ["D", n] => n.parse::<u64>().ok().map(|n| match log.pending.take() {
                    Some((p, op)) if p == n => {
                        log.done.push((n, op));
                        Ok(())
                    }
                    _ => Err(format!("end of operation {n}, which was not under way")),
                }),
                _ => None,
            };
            match parsed {
                Some(Ok(())) => {}
                Some(Err(e)) => return Err(e),
                // The last line may be cut short by the power cut itself: the
                // operation it announces had not started.
                None if last => {}
                None => return Err(format!("line {} of the log is damaged: {line:?}", i + 2)),
            }
        }
        Ok(log)
    }
}

/// What must be found on the disk.
#[derive(Debug, Default)]
pub struct Expected {
    pub dirs: BTreeSet<String>,
    /// `e` files: their content once every confirmed operation was done.
    pub edited: BTreeMap<String, Vec<u8>>,
    /// `s` files: every state they had, oldest first; `None` = missing.
    pub saved: BTreeMap<String, Vec<Option<(u64, u64)>>>,
}

/// The content of an `e` file after `op`, starting from `before`.
pub fn apply(seed: u64, n: u64, op: &Op, before: Option<&Vec<u8>>) -> Vec<u8> {
    let mut data = before.cloned().unwrap_or_default();
    match op {
        Op::New { size, .. } => data = content(seed, n, *size),
        Op::Write { offset, len, .. } => {
            let end = (*offset + *len) as usize;
            if data.len() < end {
                data.resize(end, 0);
            }
            data[*offset as usize..end].copy_from_slice(&content(seed, n, *len));
        }
        Op::Trunc { len, .. } => data.resize(*len as usize, 0),
        _ => {}
    }
    data
}

impl Expected {
    pub fn from(log: &Log) -> Expected {
        let mut e = Expected::default();
        for (n, op) in &log.done {
            e.confirm(log.seed, *n, op);
        }
        e
    }

    pub fn confirm(&mut self, seed: u64, n: u64, op: &Op) {
        let path = op.path().to_string();
        match op {
            Op::Mkdir { .. } => {
                self.dirs.insert(path);
            }
            Op::New { .. } | Op::Write { .. } | Op::Trunc { .. } => {
                let after = apply(seed, n, op, self.edited.get(&path));
                self.edited.insert(path, after);
            }
            Op::Save { size, .. } => {
                self.saved
                    .entry(path)
                    .or_insert_with(|| vec![None])
                    .push(Some((n, *size)));
            }
            Op::Delete { .. } => {
                self.saved
                    .entry(path)
                    .or_insert_with(|| vec![None])
                    .push(None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_reads_back() {
        let ops = [
            Op::Mkdir { path: "d1".into() },
            Op::New {
                path: "d1/e0.bin".into(),
                size: 10,
            },
            Op::Write {
                path: "d1/e0.bin".into(),
                offset: 8,
                len: 4,
            },
            Op::Save {
                path: "s0.bin".into(),
                size: 3,
            },
            Op::Trunc {
                path: "d1/e0.bin".into(),
                len: 5,
            },
        ];
        let mut text = Log::header("power-test/x", 7) + "\n";
        for (n, op) in ops.iter().enumerate() {
            text += &format!("B {n} {}\n", op.to_line());
            if n < 4 {
                text += &format!("D {n}\n");
            }
        }
        let log = Log::parse(&text).unwrap();
        assert_eq!(log.done.len(), 4);
        assert_eq!(log.pending, Some((4, ops[4].clone())));
        let e = Expected::from(&log);
        let mut want = content(7, 1, 10);
        want.extend_from_slice(&[0, 0]);
        want[8..12].copy_from_slice(&content(7, 2, 4));
        assert_eq!(e.edited["d1/e0.bin"], want);
        assert_eq!(e.saved["s0.bin"], vec![None, Some((3, 3))]);

        // A last line cut short is an operation not yet started.
        let cut = format!("{text}B 5 wri");
        assert!(Log::parse(&cut).is_ok());
        assert!(Log::parse(&format!("{text}D 9\n")).is_err());
        assert!(Log::parse(&format!("{text}garbage\nD 4\n")).is_err());
    }

    #[test]
    fn content_is_the_same_each_time() {
        assert_eq!(content(1, 2, 1000), content(1, 2, 1000));
        assert_ne!(content(1, 2, 1000), content(1, 3, 1000));
        assert_eq!(content(1, 2, 13).len(), 13);
    }
}
