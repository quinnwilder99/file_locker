//! The writer: changes files on the drive under test, the way programs do,
//! and logs each change once Windows has confirmed that it is saved.

use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use crate::model::{content, temp_of, Log, Op};

const EDITED: usize = 12;
const SAVED: usize = 6;
const DIRS: usize = 3;
/// Files stay below this size, so that a run fits on any USB stick.
const MAX_SIZE: u64 = 3 << 20;

/// Appends lines to the log and flushes each one to the disk.
pub struct LogFile(File);

impl LogFile {
    fn line(&mut self, text: &str) -> Result<()> {
        self.0.write_all(format!("{text}\n").as_bytes())?;
        self.0.sync_data().context("flushing the log")?;
        Ok(())
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
    /// Sizes around the 64 KiB boundaries where chunks of files meet, and
    /// some anywhere.
    fn size(&mut self, max: u64) -> u64 {
        let s = match self.below(4) {
            0 => self.below(4096),
            1 => (self.below(max / 65536 + 1) * 65536)
                .saturating_add(self.below(3))
                .saturating_sub(1),
            _ => self.below(max),
        };
        s.min(max)
    }
}

fn edited_name(i: usize) -> String {
    let dir = match i % (DIRS + 1) {
        0 => String::new(),
        d => format!("d{d}/"),
    };
    // Every third name is too long for one encrypted file name, and is kept
    // in a folder of its own in the vault.
    let long = if i % 3 == 2 {
        format!("-{}", "long".repeat(40))
    } else {
        String::new()
    };
    format!("{dir}e{i}{long}.bin")
}

fn saved_name(i: usize) -> String {
    format!("s{i}.bin")
}

pub struct Options {
    pub target: PathBuf,
    pub log_dir: PathBuf,
    pub seconds: Option<u64>,
    pub quiet: bool,
}

/// Runs until stopped, or for `seconds`. Returns the number of confirmed
/// operations; stops with an error when the drive goes away.
pub fn run(o: &Options) -> Result<u64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    fs::create_dir_all(&o.log_dir)?;
    fs::create_dir_all(o.target.join("power-test"))
        .with_context(|| format!("creating a folder in {}", o.target.display()))?;
    // A name of its own for each run, even for two in the same millisecond.
    let mut millis = now.as_millis();
    let (root, log_path, log_file) = loop {
        let stamp = format!("run-{millis}");
        let root = o.target.join("power-test").join(&stamp);
        let log_path = o.log_dir.join(format!("{stamp}.log"));
        if !root.exists() {
            match OpenOptions::new()
                .create_new(true)
                .append(true)
                .open(&log_path)
            {
                Ok(file) => break (root, log_path, file),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("creating {}", log_path.display()))
                }
            }
        }
        millis += 1;
    };
    let folder = relative_to_drive(&root)?;
    fs::create_dir(&root).with_context(|| format!("creating {}", root.display()))?;
    if same_drive(&o.target, &o.log_dir) {
        eprintln!("Note: the log is on the drive under test. Put it on another drive (--log) when that drive will be unplugged.");
    }
    let seed = (now.as_nanos() as u64) ^ (u64::from(std::process::id()) << 32) | 1;
    let mut log = LogFile(log_file);
    log.line(&Log::header(&folder, seed))?;
    println!("Writing to {}", root.display());
    println!("Log: {}", log_path.display());

    let mut rng = Rng(seed);
    let mut edited: Vec<Option<u64>> = vec![None; EDITED];
    let mut saved = [false; SAVED];
    let mut dirs = [false; DIRS + 1];
    dirs[0] = true;
    let started = Instant::now();
    let mut last_report = Instant::now();
    let mut n = 0u64;
    let mut bytes = 0u64;
    loop {
        if o.seconds
            .is_some_and(|s| started.elapsed() >= Duration::from_secs(s))
        {
            return Ok(n);
        }
        let op = pick(&mut rng, &edited, &saved, &dirs);
        log.line(&format!("B {n} {}", op.to_line()))?;
        bytes += execute(&root, seed, n, &op)
            .with_context(|| format!("operation {n}: {}", op.to_line()))?;
        log.line(&format!("D {n}"))?;
        match &op {
            Op::Mkdir { path } => dirs[path[1..].parse::<usize>()?] = true,
            Op::New { path, size } => edited[index(path)] = Some(*size),
            Op::Write { path, offset, len } => {
                let i = index(path);
                edited[i] = edited[i].map(|l| l.max(offset + len));
            }
            Op::Trunc { path, len } => edited[index(path)] = Some(*len),
            Op::Save { path, .. } => saved[index(path)] = true,
            Op::Delete { path } => saved[index(path)] = false,
        }
        n += 1;
        if !o.quiet && last_report.elapsed() >= Duration::from_secs(1) {
            last_report = Instant::now();
            print!(
                "\r{n} confirmed changes, {} MB written, {} s. Cut the power or pull the drive at any moment.  ",
                bytes >> 20,
                started.elapsed().as_secs()
            );
            let _ = std::io::stdout().flush();
        }
    }
}

/// The number in a file's name.
fn index(path: &str) -> usize {
    let name = path.rsplit('/').next().unwrap_or(path);
    let digits: String = name[1..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap_or(0)
}

fn pick(rng: &mut Rng, edited: &[Option<u64>], saved: &[bool], dirs: &[bool]) -> Op {
    let roll = rng.below(100);
    if roll < 70 {
        let i = rng.below(EDITED as u64) as usize;
        let path = edited_name(i);
        let dir = i % (DIRS + 1);
        if !dirs[dir] {
            return Op::Mkdir {
                path: format!("d{dir}"),
            };
        }
        let Some(len) = edited[i] else {
            return Op::New {
                path,
                size: rng.size(MAX_SIZE / 2),
            };
        };
        match rng.below(20) {
            0 => Op::Trunc {
                path,
                len: rng.below(len + 1),
            },
            1 => Op::New {
                path,
                size: rng.size(MAX_SIZE / 2),
            },
            2..=6 if len < MAX_SIZE => Op::Write {
                path,
                offset: len,
                len: rng.size((MAX_SIZE - len).min(256 << 10)).max(1),
            },
            _ => {
                let offset = rng.below(len.min(MAX_SIZE) + 1);
                let room = MAX_SIZE.saturating_sub(offset).max(1);
                Op::Write {
                    path,
                    offset,
                    len: rng.size(room.min(256 << 10)).max(1),
                }
            }
        }
    } else {
        let i = rng.below(SAVED as u64) as usize;
        let path = saved_name(i);
        if saved[i] && rng.below(6) == 0 {
            Op::Delete { path }
        } else {
            Op::Save {
                path,
                size: rng.size(MAX_SIZE / 3),
            }
        }
    }
}

/// Does one operation, flushed and closed. Returns the bytes written.
fn execute(root: &Path, seed: u64, n: u64, op: &Op) -> Result<u64> {
    let at = |p: &str| root.join(p.replace('/', "\\"));
    match op {
        Op::Mkdir { path } => {
            fs::create_dir(at(path))?;
            Ok(0)
        }
        Op::New { path, size } => {
            // Replacing an earlier e file this way empties it first, like a
            // program that rewrites a file from the start.
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(at(path))?;
            file.write_all(&content(seed, n, *size))?;
            file.sync_all()?;
            Ok(*size)
        }
        Op::Write { path, offset, len } => {
            let mut file = OpenOptions::new().write(true).open(at(path))?;
            file.seek(SeekFrom::Start(*offset))?;
            file.write_all(&content(seed, n, *len))?;
            file.sync_all()?;
            Ok(*len)
        }
        Op::Trunc { path, len } => {
            let file = OpenOptions::new().write(true).open(at(path))?;
            file.set_len(*len)?;
            file.sync_all()?;
            Ok(0)
        }
        Op::Save { path, size } => {
            let temp = at(&temp_of(path));
            let mut file = File::create(&temp)?;
            file.write_all(&content(seed, n, *size))?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, at(path))?;
            Ok(*size)
        }
        Op::Delete { path } => {
            fs::remove_file(at(path))?;
            Ok(0)
        }
    }
}

/// `V:\power-test\run-1` → `power-test/run-1`.
fn relative_to_drive(path: &Path) -> Result<String> {
    let absolute = std::path::absolute(path)?;
    let text = absolute.to_string_lossy().replace('\\', "/");
    let bytes = text.as_bytes();
    if bytes.len() < 3 || bytes[1] != b':' || bytes[2] != b'/' {
        bail!("give a drive, or a folder on one, such as V:\\");
    }
    Ok(text[3..].trim_end_matches('/').to_string())
}

fn same_drive(a: &Path, b: &Path) -> bool {
    let letter = |p: &Path| {
        std::path::absolute(p)
            .ok()
            .and_then(|p| p.to_string_lossy().chars().next())
            .map(|c| c.to_ascii_uppercase())
    };
    letter(a).is_some() && letter(a) == letter(b)
}
