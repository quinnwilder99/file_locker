//! Interrupts changes to encrypted files at every disk operation and checks
//! that nothing that was safely stored is lost.
//!
//! Three kinds of interruption:
//! - the app is killed: every operation so far reached the disk, none after;
//! - the power fails: in addition, anything not flushed may be missing, with
//!   writes torn at 4 KiB boundaries;
//! - the disk is full: an operation fails and the app carries on.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::content::{decrypt, encrypt, VaultFile, CHUNK_LEN};
use crate::disk::trace::{self, Op};

const KEY: [u8; 32] = [7; 32];
const CHUNK: u64 = CHUNK_LEN as u64;

/// Deterministic xorshift, so failures reproduce.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 8) % n.max(1)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        // Never zero, so that a lost write is told from a hole.
        let mut x = self.next();
        (0..len)
            .map(|_| {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                (x >> 56) as u8 | 1
            })
            .collect()
    }
}

/// A place to change a file in: the file and its journal folder.
struct Place {
    dir: tempfile::TempDir,
}

impl Place {
    fn new() -> Self {
        Place {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join("file.flk")
    }

    fn journals(&self) -> PathBuf {
        self.dir.path().join("journal")
    }

    fn open(&self) -> crate::Result<VaultFile> {
        VaultFile::open(&KEY, &self.file(), &self.journals())
    }

    fn put(&self, files: &HashMap<PathBuf, Vec<u8>>, from: &Place) {
        let _ = fs::remove_dir_all(self.journals());
        fs::create_dir(self.journals()).unwrap();
        for (path, bytes) in files {
            let relative = path.strip_prefix(from.dir.path()).unwrap();
            fs::write(self.dir.path().join(relative), bytes).unwrap();
        }
    }

    /// The plaintext, read the strict way: whole-file decryption.
    fn contents(&self) -> crate::Result<Vec<u8>> {
        let mut plain = Vec::new();
        decrypt(&KEY, &fs::read(self.file()).unwrap()[..], &mut plain)?;
        Ok(plain)
    }

    fn journal_count(&self) -> usize {
        fs::read_dir(self.journals()).map_or(0, |d| d.count())
    }
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Write { offset: u64, len: usize },
    SetLen(u64),
    Sync,
}

/// Contents after a number of disk operations.
struct State {
    ops: usize,
    contents: Vec<u8>,
    synced: bool,
}

fn random_steps(rng: &mut Rng, initial: u64) -> Vec<Step> {
    let mut len = initial;
    (0..6)
        .map(|_| match rng.below(10) {
            // An append, the most common change of all.
            0..=2 => {
                let size = 1 + rng.below(CHUNK + CHUNK / 2);
                let step = Step::Write {
                    offset: len,
                    len: size as usize,
                };
                len += size;
                step
            }
            3..=5 => {
                let offset = rng.below(len + CHUNK / 2);
                let size = 1 + rng.below(CHUNK * 3 / 2);
                len = len.max(offset + size);
                Step::Write {
                    offset,
                    len: size as usize,
                }
            }
            6 => {
                // Often exactly on a chunk boundary, where the bugs live.
                len = rng.below(4) * CHUNK + rng.below(2) * rng.below(CHUNK);
                Step::SetLen(len)
            }
            7 => {
                len = len * rng.below(100) / 100;
                Step::SetLen(len)
            }
            _ => Step::Sync,
        })
        .collect()
}

fn apply(
    step: Step,
    file: &mut VaultFile,
    model: &mut Vec<u8>,
    rng: &mut Rng,
) -> crate::Result<()> {
    match step {
        Step::Write { offset, len } => {
            let data = rng.bytes(len);
            file.write_at(offset, &data)?;
            let end = offset as usize + len;
            if model.len() < end {
                model.resize(end, 0);
            }
            model[offset as usize..end].copy_from_slice(&data);
        }
        Step::SetLen(len) => {
            file.set_len(len)?;
            model.resize(len as usize, 0);
        }
        Step::Sync => file.sync()?,
    }
    Ok(())
}

/// The disk after `ops` were interrupted. With `lossy`, operations since a
/// file's last flush may be missing, whole or in part.
fn disk_after(
    start: &HashMap<PathBuf, Vec<u8>>,
    ops: &[Op],
    lossy: Option<&mut Rng>,
) -> HashMap<PathBuf, Vec<u8>> {
    let mut files = start.clone();
    let mut last_sync: HashMap<&Path, usize> = HashMap::new();
    for (i, op) in ops.iter().enumerate() {
        if let Op::Sync(path) = op {
            last_sync.insert(path, i);
        }
    }
    let mut none = Rng::new(1);
    let is_lossy = lossy.is_some();
    let rng = lossy.unwrap_or(&mut none);
    // How likely an unflushed operation is lost differs from case to case.
    let odds = rng.below(4);
    for (i, op) in ops.iter().enumerate() {
        let path = match op {
            Op::Create(p) | Op::Write(p, ..) | Op::SetLen(p, _) | Op::Sync(p) | Op::Remove(p) => p,
        };
        let flushed = last_sync.get(path.as_path()).is_some_and(|&s| i < s);
        let mut lost = || is_lossy && !flushed && rng.below(4) <= odds;
        match op {
            Op::Create(_) if !lost() => {
                files.insert(path.clone(), Vec::new());
            }
            Op::Remove(_) if !lost() => {
                files.remove(path);
            }
            Op::SetLen(_, len) if !lost() => {
                if let Some(file) = files.get_mut(path) {
                    file.resize(*len as usize, 0);
                }
            }
            Op::Write(_, offset, data) => {
                let Some(file) = files.get_mut(path) else {
                    continue;
                };
                let mut at = 0;
                while at < data.len() {
                    let pos = *offset as usize + at;
                    let len = (4096 - pos % 4096).min(data.len() - at);
                    if !lost() {
                        if file.len() < pos + len {
                            file.resize(pos + len, 0);
                        }
                        file[pos..pos + len].copy_from_slice(&data[at..at + len]);
                    }
                    at += len;
                }
            }
            _ => {}
        }
    }
    files
}

/// Runs random changes, then checks every way they could have been cut short.
fn interrupt_everywhere(seed: u64) {
    let mut rng = Rng::new(seed);
    let place = Place::new();
    let initial_len = match rng.below(5) {
        0 => rng.below(200),
        1 => (1 + rng.below(3)) * CHUNK,
        _ => rng.below(3 * CHUNK),
    };
    let mut model = rng.bytes(initial_len as usize);
    let mut sealed = Vec::new();
    encrypt(&KEY, &model[..], &mut sealed).unwrap();
    fs::write(place.file(), &sealed).unwrap();
    let start = HashMap::from([(place.file(), sealed)]);
    let steps = random_steps(&mut rng, initial_len);

    trace::start(None);
    let mut file = place.open().unwrap();
    let mut states = vec![State {
        ops: 0,
        contents: model.clone(),
        synced: true,
    }];
    for &step in &steps {
        apply(step, &mut file, &mut model, &mut rng).unwrap();
        states.push(State {
            ops: trace::count(),
            contents: model.clone(),
            synced: matches!(step, Step::Sync),
        });
    }
    drop(file);
    let ops = trace::stop();
    states.push(State {
        ops: ops.len(),
        contents: model.clone(),
        synced: true,
    });
    assert_eq!(place.contents().unwrap(), model);
    assert_eq!(place.journal_count(), 0, "a closed file leaves no journal");

    let after = Place::new();
    for cut in 0..=ops.len() {
        let done = states.iter().rposition(|s| s.ops <= cut).unwrap();
        let next = (done + 1).min(states.len() - 1);
        for round in 0..3 {
            let what = || format!("seed {seed}, cut {cut}, round {round}, steps {steps:?}");
            // Round 0: killed. Others: power cut.
            let lossy = round > 0;
            let durable = states[..=done].iter().rposition(|s| s.synced).unwrap();
            let from = if lossy { durable } else { done };
            let possible = &states[from..=next];
            // A file that was new or empty since the last flush has no safely
            // stored contents to go back to, like on any drive.
            let emptied = states[durable..=next].iter().any(|s| s.contents.is_empty());

            let mut loss = Rng::new(seed * 1000 + cut as u64 * 10 + round);
            let disk = disk_after(&start, &ops[..cut], lossy.then_some(&mut loss));
            after.put(&disk, &place);

            // Sometimes the repair itself is interrupted, too.
            if round == 2 {
                trace::start(Some(loss.below(4) as usize));
                let _ = after.open();
                trace::stop();
            }
            let opened = after.open();
            if opened.is_err() && emptied {
                continue;
            }
            drop(opened.unwrap_or_else(|e| panic!("cannot open: {e}; {}", what())));
            let found = match after.contents() {
                Err(_) if emptied => continue,
                found => found.unwrap_or_else(|e| panic!("damaged: {e}; {}", what())),
            };
            if emptied {
                continue;
            }
            assert_eq!(after.journal_count(), 0, "{}", what());
            if !lossy {
                assert!(
                    possible.iter().any(|s| s.contents.len() == found.len()),
                    "length {}; {}",
                    found.len(),
                    what()
                );
            }
            let least = possible.iter().map(|s| s.contents.len()).min().unwrap() as u64;
            assert!(
                found.len() as u64 >= least / CHUNK * CHUNK
                    && (found.len() as u64 >= least
                        || states[durable].contents.len() as u64 > least),
                "only {} of {least} bytes left; {}",
                found.len(),
                what()
            );
            for (i, byte) in found.iter().enumerate() {
                assert!(
                    possible.iter().any(|s| s.contents.get(i) == Some(byte)),
                    "byte {i} was never there; {}",
                    what()
                );
            }
        }
    }
}

/// Makes each disk operation fail in turn, as a full disk would.
fn fail_everywhere(seed: u64) {
    for fail_at in 0.. {
        let mut rng = Rng::new(seed);
        let place = Place::new();
        let initial_len = rng.below(5 * CHUNK / 2);
        let mut model = rng.bytes(initial_len as usize);
        let mut sealed = Vec::new();
        encrypt(&KEY, &model[..], &mut sealed).unwrap();
        fs::write(place.file(), &sealed).unwrap();
        let steps = random_steps(&mut rng, initial_len);

        let mut file = place.open().unwrap();
        let mut failed = false;
        trace::start(Some(fail_at));
        for &step in &steps {
            let what = || format!("seed {seed}, failure {fail_at} in {step:?}, steps {steps:?}");
            let before = model.clone();
            let mut attempt = model.clone();
            let mut again = Rng(rng.0);
            if apply(step, &mut file, &mut attempt, &mut rng).is_ok() {
                model = attempt;
                continue;
            }
            failed = true;
            // What the step was meant to do.
            let mut goal = before.clone();
            match step {
                Step::Write { offset, len } => {
                    let end = offset as usize + len;
                    if goal.len() < end {
                        goal.resize(end, 0);
                    }
                    goal[offset as usize..end].copy_from_slice(&again.bytes(len));
                }
                Step::SetLen(len) => goal.resize(len as usize, 0),
                Step::Sync => {}
            }
            // The file still works, and holds only old or new bytes.
            let mut now = vec![0; file.len() as usize];
            file.read_at(0, &mut now)
                .unwrap_or_else(|e| panic!("unreadable: {e}; {}", what()));
            assert!(
                now.len() == before.len() || now.len() == goal.len(),
                "{}",
                what()
            );
            for (i, byte) in now.iter().enumerate() {
                assert!(
                    before.get(i) == Some(byte) || goal.get(i) == Some(byte),
                    "byte {i}; {}",
                    what()
                );
            }
            model = now;
        }
        drop(file);
        trace::stop();
        assert_eq!(
            place.contents().unwrap(),
            model,
            "seed {seed}, failure {fail_at}"
        );
        // One more round proves that a leftover journal does no harm.
        drop(place.open().unwrap());
        assert_eq!(place.contents().unwrap(), model);
        if !failed && fail_at > 200 {
            break;
        }
    }
}

macro_rules! seeds {
    ($($name:ident: $run:ident($seeds:expr);)*) => {$(
        #[test]
        fn $name() {
            for seed in $seeds {
                $run(seed);
            }
        }
    )*};
}

seeds! {
    interrupted_changes_1: interrupt_everywhere(1..5);
    interrupted_changes_2: interrupt_everywhere(5..9);
    interrupted_changes_3: interrupt_everywhere(9..13);
    interrupted_changes_4: interrupt_everywhere(13..17);
    failing_writes: fail_everywhere(1..3);
}

/// Many more cases: `cargo test --release -p vault-core -- --ignored soak`.
#[test]
#[ignore = "long; run it after changing content.rs, journal.rs or disk.rs"]
fn soak() {
    let first: u64 = std::env::var("SOAK_FROM").map_or(1000, |s| s.parse().unwrap());
    let started = std::time::Instant::now();
    let next = std::sync::atomic::AtomicU64::new(first);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                while started.elapsed().as_secs() < 45 {
                    let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    interrupt_everywhere(seed);
                    if seed.is_multiple_of(20) {
                        fail_everywhere(seed);
                    }
                }
            });
        }
    });
    println!("{} seeds", next.into_inner() - first);
}
