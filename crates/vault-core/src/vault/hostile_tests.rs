//! Damaged and malicious vaults: known attacks one by one, and random damage
//! by the thousand. Whatever is on the disk, File Locker must not crash or
//! hang, never pass off anything but real contents as contents, and touch
//! nothing outside the vault.
//!
//! Many more random cases: `cargo test --release -p vault-core --lib -- --ignored fuzz_`,
//! optionally with `FUZZ_FROM` (first seed) and `FUZZ_SECONDS` (per test).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant};

use super::*;
use crate::config::{BACKUP_FILE, CONFIG_FILE};
use crate::content::CHUNK_LEN;
use crate::RecoveryKey;

const KDF: KdfParams = KdfParams {
    memory_kib: 8,
    iterations: 1,
    parallelism: 1,
};
const PASSWORD: &[u8] = b"pw";
const SECRET: [u8; 32] = [3; 32];

// ---------------------------------------------------------------- known attacks

fn small_vault(root: &Path) -> Vault {
    let (vault, _) = Vault::create(root, PASSWORD, KDF).unwrap();
    for dir in ["/Docs", "/Docs/Sub", "/Docs/Sub/Deeper", "/Other"] {
        vault.create_dir(dir).unwrap();
    }
    for path in ["/Docs/a", "/Docs/Sub/b", "/Docs/Sub/Deeper/c", "/Other/d"] {
        write(&vault, path, path.as_bytes()).unwrap();
    }
    vault
}

fn write(vault: &Vault, path: &str, data: &[u8]) -> Result<()> {
    let mut file = match vault.open_file(path) {
        Err(Error::NotFound(_)) => vault.create_file(path)?,
        file => file?,
    };
    file.set_len(0)?;
    file.write_at(0, data)?;
    file.sync()
}

fn read(vault: &Vault, path: &str) -> Result<Vec<u8>> {
    let mut file = vault.open_file(path)?;
    let mut data = vec![0; file.len() as usize];
    let n = file.read_at(0, &mut data)?;
    assert_eq!(n, data.len());
    Ok(data)
}

/// The file that holds the folder ID of `path`.
fn dir_id_file(vault: &Vault, path: &str) -> PathBuf {
    let (parent, name) = vault.parent_and_name(path).unwrap();
    vault.node(&parent, name).unwrap().dir_id()
}

#[test]
fn a_folder_inside_itself_is_not_followed_forever() {
    // Folder IDs are not secret, so anyone who can write to the vault's
    // folder can do this.
    for (inner, outer) in [
        ("/Docs/Sub/Deeper", "/Docs"),
        ("/Docs/Sub/Deeper", "/Docs/Sub"),
        ("/Docs/Sub", "/Docs"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut vault = small_vault(&tmp.path().join("v"));
        let id = fs::read(dir_id_file(&vault, outer)).unwrap();
        fs::write(dir_id_file(&vault, inner), id).unwrap();

        assert!(matches!(vault.list(inner), Err(Error::Corrupt(_))));
        let again = format!("{inner}{}", inner.strip_prefix(outer).unwrap());
        assert!(vault.stat(&again).is_err() && vault.find(&again).is_err());
        assert!(vault.export("/", &tmp.path().join("out")).is_err());
        assert!(vault
            .import_replacing(&tmp.path().join("v").join(CONFIG_FILE), inner)
            .is_err());
        let check = vault.check_contents(&mut |_| true).unwrap();
        assert!(check.problems.iter().any(|p| p.path == inner));
        let report = vault.replace_keys(b"x", &mut |_| true).unwrap();
        assert!(report.recovery.is_none());

        // Deleting it removes only the false entry, not the outer folder.
        vault.remove(inner).unwrap();
        assert_eq!(read(&vault, "/Docs/a").unwrap(), b"/Docs/a");
        vault.export("/", &tmp.path().join("out2")).unwrap();
    }
}

#[test]
fn weakened_password_protection_does_not_outlive_a_reset() {
    let tmp = tempfile::tempdir().unwrap();
    let (vault, recovery) = Vault::create(tmp.path(), PASSWORD, KdfParams::DEFAULT).unwrap();
    drop(vault);
    // An attacker makes the password cheap to guess. It stops working, so the
    // user resets it with the recovery key.
    for (memory, iterations) in [(32, 1), (32, 64), (256 * 1024, 1)] {
        for file in [CONFIG_FILE, BACKUP_FILE] {
            let path = tmp.path().join(file);
            let mut json: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            json["kdf"]["memory_kib"] = memory.into();
            json["kdf"]["iterations"] = iterations.into();
            fs::write(&path, json.to_string()).unwrap();
        }
        assert!(Vault::unlock(tmp.path(), PASSWORD).is_err());
        let mut vault = Vault::unlock_with_recovery_key(tmp.path(), &recovery).unwrap();
        vault.change_password(b"new").unwrap();
        let at_least_default = |kdf: KdfParams| {
            let d = KdfParams::DEFAULT;
            (kdf.memory_kib, kdf.parallelism) == (d.memory_kib, d.parallelism)
                && kdf.iterations >= d.iterations
        };
        assert!(at_least_default(vault.config.kdf), "{:?}", vault.config.kdf);
        drop(vault);
        let vault = Vault::unlock(tmp.path(), b"new").unwrap();
        assert!(at_least_default(vault.config.kdf), "{:?}", vault.config.kdf);
    }
}

#[test]
fn names_from_a_strangers_vault_stay_inside_the_export_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = small_vault(&tmp.path().join("v"));
    let root = vault.root_dir();
    let never = [
        "C:evil",
        "a.txt:hidden",
        "<",
        "a\"b",
        "what?",
        "a*",
        "a|b",
        "bell\u{7}",
    ];
    let only_in_the_vault = ["dot.", "space ", "NUL", "com1", "Lpt²"];
    for (i, name) in never.iter().chain(&only_in_the_vault).enumerate() {
        let path = format!("/{name}");
        if i < never.len() {
            assert!(vault.create_file(&path).is_err(), "{name}");
            assert!(vault.create_dir(&path).is_err(), "{name}");
            assert!(vault.rename("/Docs/a", &path).is_err(), "{name}");
        }
        // A vault made by a program without these checks.
        let node = vault.node(&root, name).unwrap();
        let journals = tmp.path().join("v").join(JOURNAL_DIR);
        drop(VaultFile::create(&vault.keys.content, &node.contents(), &journals).unwrap());
        assert!(vault.list("/").unwrap().iter().any(|e| e.name == *name));
        let one = vault.export(&path, &tmp.path().join(format!("one{i}")));
        assert!(matches!(one, Err(Error::InvalidName(_))), "{name}");
        // Everything else is exported.
        let all = vault
            .export("/", &tmp.path().join(format!("all{i}")))
            .unwrap();
        assert_eq!(all.files, 4);
        assert_eq!(all.not_exported.len(), 1);
        assert_eq!(all.not_exported[0].path, path);
        // What the drive hides, Check tells.
        let check = vault.check_contents(&mut |_| true).unwrap();
        let told: Vec<&String> = check.problems.iter().map(|p| &p.path).collect();
        assert_eq!(told, if i < never.len() { vec![&path] } else { vec![] });
        // It can still be renamed, and deleted.
        vault.rename(&path, "/harmless").unwrap();
        vault.remove("/harmless").unwrap();
    }
    assert!(!Path::new("C:evil").exists());
    vault.export("/", &tmp.path().join("all")).unwrap();
}

#[test]
fn names_that_differ_only_by_case_do_not_overwrite_each_other() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = small_vault(&tmp.path().join("v"));
    vault.create_file("/Docs/A").unwrap();
    write(&vault, "/Docs/A", b"upper").unwrap();
    let out = tmp.path().join("out");
    let stats = vault.export("/", &out).unwrap();
    assert_eq!(stats.files, 4);
    let left_out: Vec<&str> = stats.not_exported.iter().map(|p| &p.path[..]).collect();
    assert_eq!(left_out, ["/Docs/a"]);
    assert_eq!(fs::read(out.join("Docs/A")).unwrap(), b"upper");
}

/// Makes `link` a junction to `target`; unlike symbolic links, anyone may.
fn junction(link: &Path, target: &Path) {
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([link, target])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
}

/// Moves `folder` out of the vault, to beside someone's own files, and leaves
/// a junction to it, so that everything still seems to be in place.
fn redirect(folder: &Path, outside: &Path) {
    fs::create_dir_all(outside).unwrap();
    for item in fs::read_dir(folder).into_iter().flatten().flatten() {
        fs::rename(item.path(), outside.join(item.file_name())).unwrap();
    }
    let _ = fs::remove_dir(folder);
    fs::create_dir_all(outside.join("own")).unwrap();
    fs::write(outside.join("precious"), b"precious").unwrap();
    fs::write(outside.join("own/precious"), b"precious").unwrap();
    junction(folder, outside);
}

/// The places in a vault where a junction could be planted.
fn places(vault: &Vault, root: &Path) -> Vec<PathBuf> {
    let docs = vault.resolve_dir(&["Docs"], "/Docs").unwrap().storage;
    let top = vault.root_dir().storage;
    let entry = dir_id_file(vault, "/Docs").parent().unwrap().to_path_buf();
    [
        root.join("d"),
        top.parent().unwrap().into(),
        top,
        docs.parent().unwrap().into(),
        docs,
        entry,
        root.join(JOURNAL_DIR),
    ]
    .iter()
    .map(|p| p.strip_prefix(root).unwrap().to_path_buf())
    .collect()
}

#[test]
fn links_planted_in_a_vault_do_not_lead_out_of_it() {
    for i in 0..7 {
        for action in 0..4 {
            let tmp = tempfile::tempdir().unwrap();
            let (root, outside) = (tmp.path().join("v"), tmp.path().join("outside"));
            let vault = small_vault(&root);
            let place = places(&vault, &root)[i].clone();
            drop(vault);
            redirect(&root.join(&place), &outside);
            let before = load(&outside);
            if let Ok(mut vault) = Vault::unlock(&root, PASSWORD) {
                let _ = match action {
                    0 => vault.remove("/Docs").map(|_| ()),
                    1 => write(&vault, "/Docs/new", b"new"),
                    2 => vault.replace_keys(b"new", &mut |_| true).map(|_| ()),
                    _ => vault.rename("/Docs", "/Other/moved"),
                };
            }
            assert!(before == load(&outside), "{place:?}, action {action}");
        }
    }
}

#[test]
fn links_planted_in_a_backup_do_not_lead_out_of_it() {
    for i in 0..7 {
        let tmp = tempfile::tempdir().unwrap();
        let (root, dest) = (tmp.path().join("v"), tmp.path().join("b"));
        let outside = tmp.path().join("outside");
        let vault = small_vault(&root);
        vault.back_up(&dest, &mut |_| true).unwrap();
        let place = places(&vault, &root)[i].clone();
        redirect(&dest.join(&place), &outside);
        let before = load(&outside);
        write(&vault, "/Docs/a", b"changed").unwrap();
        write(&vault, "/Docs/new", b"new").unwrap();
        vault.remove("/Docs/Sub").unwrap();
        let _ = vault.back_up(&dest, &mut |_| true);
        assert!(before == load(&outside), "{place:?}");
    }
}

#[test]
fn a_damaged_key_slot_does_not_spoil_the_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, dest) = (tmp.path().join("v"), tmp.path().join("b"));
    let (vault, recovery) = Vault::create(&root, PASSWORD, KDF).unwrap();
    vault.back_up(&dest, &mut |_| true).unwrap();
    // One wrong byte in the recovery slot; the password still works, so
    // nothing seems wrong.
    spoil_slot(&root.join(CONFIG_FILE), "recovery");
    drop(vault);

    let mut vault = Vault::unlock(&root, PASSWORD).unwrap();
    assert_eq!(
        vault.check_contents(&mut |_| true).unwrap().problems.len(),
        1
    );
    let report = vault.back_up(&dest, &mut |_| true).unwrap();
    assert_eq!(report.check.problems.len(), 1);
    Vault::unlock_with_recovery_key(&dest, &recovery).unwrap();

    // The advice given helps.
    let recovery = vault.replace_recovery_key().unwrap();
    assert!(vault
        .check_contents(&mut |_| true)
        .unwrap()
        .problems
        .is_empty());
    vault.back_up(&dest, &mut |_| true).unwrap();
    drop(vault);
    for folder in [&root, &dest] {
        Vault::unlock_with_recovery_key(folder, &recovery).unwrap();
        Vault::unlock(folder, PASSWORD).unwrap();
    }
}

/// Changes one letter of a wrapped key in `file`, which stays valid JSON.
fn spoil_slot(file: &Path, kind: &str) {
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    let slots = json["slots"].as_array_mut().unwrap();
    let slot = slots.iter_mut().find(|s| s["kind"] == kind).unwrap();
    let key = slot["wrapped_key"].as_str().unwrap();
    let first = if key.starts_with('A') { "B" } else { "A" };
    slot["wrapped_key"] = format!("{first}{}", &key[1..]).into();
    fs::write(file, json.to_string()).unwrap();
}

#[test]
fn a_damaged_key_slot_is_bridged_by_the_spare_copy() {
    for (kind, file) in [
        ("password", CONFIG_FILE),
        ("recovery", CONFIG_FILE),
        ("password", BACKUP_FILE),
        ("recovery", BACKUP_FILE),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (root, dest) = (tmp.path().join("v"), tmp.path().join("b"));
        let (vault, recovery) = Vault::create(&root, PASSWORD, KDF).unwrap();
        assert!(!vault.keys_in_doubt());
        drop(vault);
        spoil_slot(&root.join(file), kind);
        assert!(matches!(
            Vault::unlock(&root, b"other"),
            Err(Error::WrongPassword)
        ));
        let by_key = Vault::unlock_with_recovery_key(&root, &recovery).unwrap();
        assert!(by_key.keys_in_doubt());
        drop(by_key);
        let mut vault = Vault::unlock(&root, PASSWORD).unwrap();
        assert!(vault.keys_in_doubt());
        // A first backup gets the copy that is known to open.
        vault.back_up(&dest, &mut |_| true).unwrap();
        Vault::unlock(&dest, PASSWORD).unwrap();
        // Both ways to put it right.
        if kind == "password" {
            vault.replace_recovery_key().unwrap();
        } else {
            let report = vault.replace_keys(PASSWORD, &mut |_| true).unwrap();
            assert!(report.recovery.is_some());
        }
        assert!(!vault.keys_in_doubt());
        drop(vault);
        assert!(!Vault::unlock(&root, PASSWORD).unwrap().keys_in_doubt());
    }
}

#[test]
fn impossible_password_settings_are_replaced_by_the_spare_copy() {
    for (field, value) in [
        ("iterations", 0),
        ("iterations", u32::MAX),
        ("memory_kib", 0),
        ("memory_kib", u32::MAX),
        ("parallelism", 0),
        ("parallelism", 1000),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        drop(small_vault(tmp.path()));
        let path = tmp.path().join(CONFIG_FILE);
        let good = fs::read(&path).unwrap();
        let mut json: serde_json::Value = serde_json::from_slice(&good).unwrap();
        json["kdf"][field] = value.into();
        fs::write(&path, json.to_string()).unwrap();
        let vault = Vault::unlock(tmp.path(), PASSWORD).unwrap();
        let check = vault.check_contents(&mut |_| true).unwrap();
        assert!(check.problems.is_empty() && check.repaired.len() == 1);
        assert_eq!(fs::read(&path).unwrap(), good);
    }
    // Each allowed by itself, but together minutes of work.
    let slow = KdfParams {
        memory_kib: 4 << 20,
        iterations: 64,
        parallelism: 4,
    };
    assert!(slow.validate().is_err());
    let most = KdfParams {
        iterations: 32,
        ..KdfParams::DEFAULT
    };
    assert!(most.validate().is_ok());
}

#[test]
fn swapped_folders_are_like_renamed_ones() {
    // Not detected (see the threat model), but nothing gets mixed up.
    let tmp = tempfile::tempdir().unwrap();
    let vault = small_vault(&tmp.path().join("v"));
    let (a, b) = (dir_id_file(&vault, "/Docs"), dir_id_file(&vault, "/Other"));
    let (id_a, id_b) = (fs::read(&a).unwrap(), fs::read(&b).unwrap());
    fs::write(&a, id_b).unwrap();
    fs::write(&b, id_a).unwrap();
    assert_eq!(read(&vault, "/Docs/d").unwrap(), b"/Other/d");
    assert_eq!(read(&vault, "/Other/Sub/b").unwrap(), b"/Docs/Sub/b");
}

#[test]
fn oversized_small_files_are_refused_quickly() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = small_vault(tmp.path());
    // Sparse, so this takes no space. Read in full it would take 40 GB of memory.
    let grow = |path: &Path| {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_len(40 << 30).unwrap();
    };
    let sparse = std::process::Command::new("fsutil")
        .args(["sparse", "setflag"])
        .arg(dir_id_file(&vault, "/Other"))
        .output();
    if !sparse.is_ok_and(|o| o.status.success()) {
        eprintln!("skipping: no sparse files here");
        return;
    }
    grow(&dir_id_file(&vault, "/Other"));
    let started = Instant::now();
    assert!(vault.list("/Other").is_err());
    assert!(!vault
        .check_contents(&mut |_| true)
        .unwrap()
        .problems
        .is_empty());
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn absurd_offsets_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = small_vault(tmp.path());
    let mut file = vault.open_file("/Docs/a").unwrap();
    for offset in [
        1 << 62,
        i64::MAX as u64,
        1 << 63,
        u64::MAX - 70_000,
        u64::MAX - 1,
    ] {
        assert!(file.write_at(offset, b"x").is_err(), "{offset}");
        assert!(file.set_len(offset).is_err(), "{offset}");
        assert_eq!(file.read_at(offset, &mut [0; 10]).unwrap(), 0);
    }
    drop(file);
    assert_eq!(read(&vault, "/Docs/a").unwrap(), b"/Docs/a");
}

// ---------------------------------------------------------------- random damage

/// Deterministic, so that failures reproduce from their seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // SplitMix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// Changes bytes the ways damage and attacks do.
fn mutate(rng: &mut Rng, data: &mut Vec<u8>, others: &[&Vec<u8>]) {
    // Often at a boundary, where the bugs live.
    let edges = [
        0,
        4,
        5,
        17,
        33,
        65,
        93,
        65 + 65_564,
        65 + 2 * 65_564,
        data.len(),
    ];
    let at = if rng.below(2) == 0 {
        (*rng.pick(&edges) + rng.below(3)).saturating_sub(1)
    } else {
        rng.below(data.len() + 1)
    }
    .min(data.len());
    let len = match rng.below(3) {
        0 => 1 + rng.below(16),
        1 => 65_564,
        _ => rng.below(data.len() + 1),
    }
    .min(data.len() - at);
    match rng.below(10) {
        0 | 1 if at < data.len() => data[at] ^= 1 << rng.below(8),
        2 => {
            let new = rng.bytes(len);
            data[at..at + len].copy_from_slice(&new);
        }
        3 => data[at..at + len].fill(0),
        4 => data.truncate(at),
        5 => {
            let extra = 1 + rng.below(100);
            data.extend(rng.bytes(extra));
        }
        6 => {
            data.drain(at..at + len);
        }
        7 => {
            let copy = data[at..at + len].to_vec();
            let to = rng.below(data.len() + 1);
            data.splice(to..to, copy);
        }
        8 => {
            // The same place in another file, as if blocks had been mixed up.
            let other = rng.pick(others);
            let len = len.min(other.len().saturating_sub(at));
            if len > 0 {
                data[at..at + len].copy_from_slice(&other[at..at + len]);
            }
        }
        _ => data.clear(),
    }
}

/// Runs `case` for many seeds, several at a time, and reports the seed that
/// panics or hangs. A stack overflow names it too: it is the thread's name.
fn fuzz(cases: u64, case: fn(&mut Rng)) {
    let from: u64 = std::env::var("FUZZ_FROM").map_or(1, |s| s.parse().unwrap());
    let seconds: Option<u64> = std::env::var("FUZZ_SECONDS")
        .ok()
        .map(|s| s.parse().unwrap());
    let started = Instant::now();
    let next = Arc::new(AtomicU64::new(from));
    let workers = std::thread::available_parallelism()
        .map_or(2, |n| n.get() / 2)
        .clamp(1, 6);
    let (failed, failures) = mpsc::channel::<String>();
    for _ in 0..workers {
        let (next, failed) = (next.clone(), failed.clone());
        std::thread::spawn(move || loop {
            let seed = next.fetch_add(1, Ordering::SeqCst);
            let go_on = match seconds {
                Some(s) => started.elapsed() < Duration::from_secs(s),
                None => seed < from + cases,
            };
            if !go_on {
                return;
            }
            let (done, wait) = mpsc::channel();
            std::thread::Builder::new()
                .name(format!("seed {seed}"))
                .spawn(move || {
                    let ok = catch_unwind(AssertUnwindSafe(|| case(&mut Rng(seed)))).is_ok();
                    let _ = done.send(ok);
                })
                .unwrap();
            let why = match wait.recv_timeout(Duration::from_secs(60)) {
                Ok(true) => continue,
                Ok(false) => "failed",
                Err(RecvTimeoutError::Timeout) => "hangs",
                Err(_) => "died",
            };
            let _ = failed.send(format!("seed {seed} {why}"));
            return;
        });
    }
    drop(failed);
    if let Ok(why) = failures.recv() {
        panic!("{why}");
    }
    eprintln!(
        "{} cases in {:.1?}",
        next.load(Ordering::SeqCst) - from - workers as u64,
        started.elapsed()
    );
}

type Files = BTreeMap<PathBuf, Vec<u8>>;

/// A vault and a backup of it, kept in memory to start every case from.
struct Template {
    vault: Files,
    backup: Files,
    /// Vault path → contents.
    contents: BTreeMap<String, Vec<u8>>,
    names: BTreeSet<String>,
    dirs: Vec<String>,
}

fn template() -> &'static Template {
    static TEMPLATE: OnceLock<Template> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("vault");
        let (mut vault, _) = Vault::create(&root, PASSWORD, KDF).unwrap();
        let recovery = RecoveryKey::from_bytes_for_test(SECRET);
        let slot = recovery_slot(&vault.master, &recovery).unwrap();
        vault.config.replace_slot(slot);
        vault.config.save(&root).unwrap();

        let (d, n) = ("d".repeat(200), "n".repeat(200));
        let dirs = [
            "/Docs",
            "/Docs/Sub",
            "/Docs/Sub/Deeper",
            "/Other",
            "/Empty",
            &format!("/Docs/{d}"),
        ]
        .map(String::from)
        .to_vec();
        for dir in &dirs {
            vault.create_dir(dir).unwrap();
        }
        let mut contents = BTreeMap::new();
        for (path, size) in [
            ("/nothing".to_string(), 0),
            ("/small".into(), 5),
            ("/Docs/chunk".into(), CHUNK_LEN),
            ("/Docs/big".into(), 2 * CHUNK_LEN + 9_000),
            ("/Docs/Sub/x".into(), 100),
            ("/Docs/Sub/Deeper/y".into(), 70_000),
            ("/Other/z".into(), 1_000),
            (format!("/Docs/{d}/deep"), 300),
            (format!("/Docs/{n}"), 10),
        ] {
            let data = Rng(size as u64).bytes(size);
            write(&vault, &path, &data).unwrap();
            contents.insert(path, data);
        }
        let backup = tmp.path().join("backup");
        vault.back_up(&backup, &mut |_| true).unwrap();
        let names = dirs
            .iter()
            .chain(contents.keys())
            .map(|p| p.rsplit('/').next().unwrap().to_string())
            .collect();
        Template {
            vault: load(&root),
            backup: load(&backup),
            contents,
            names,
            dirs,
        }
    })
}

/// Files by path relative to `root`; an empty folder is listed as `<path>/.`.
fn load(root: &Path) -> Files {
    fn walk(root: &Path, dir: &Path, out: &mut Files) {
        let items: Vec<_> = fs::read_dir(dir).unwrap().flatten().collect();
        if items.is_empty() {
            out.insert(dir.strip_prefix(root).unwrap().join("EMPTY"), Vec::new());
        }
        for item in items {
            let path = item.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.insert(
                    path.strip_prefix(root).unwrap().into(),
                    fs::read(&path).unwrap(),
                );
            }
        }
    }
    let mut out = Files::new();
    walk(root, root, &mut out);
    out
}

fn store(root: &Path, files: &Files) {
    for (path, data) in files {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        if !path.ends_with("EMPTY") {
            fs::write(path, data).unwrap();
        }
    }
}

/// Damages the vault. Returns whether its folder structure was touched, and
/// not only file contents.
fn damage(rng: &mut Rng, files: &mut Files) -> bool {
    let paths: Vec<PathBuf> = files.keys().cloned().collect();
    let is = |p: &Path, name: &str| p.file_name().is_some_and(|f| f == name);
    let contents: Vec<&PathBuf> = paths
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "flk") && !is(p, LONG_NAME_FILE))
        .collect();
    let ids: Vec<&PathBuf> = paths.iter().filter(|p| is(p, DIR_ID_FILE)).collect();
    let path = rng.pick(&paths).clone();
    match rng.below(12) {
        0..=3 => {
            let path = (*rng.pick(&contents)).clone();
            let mut data = files[&path].clone();
            let others: Vec<&Vec<u8>> = contents.iter().map(|p| &files[*p]).collect();
            mutate(rng, &mut data, &others);
            files.insert(path, data);
            return false;
        }
        // Any file, so also names, folder IDs and vault.json.
        4 | 5 => {
            let mut data = files[&path].clone();
            let others: Vec<&Vec<u8>> = files.values().collect();
            mutate(rng, &mut data, &others);
            files.insert(path, data);
        }
        // Folder IDs of other folders: swaps, copies, and circles.
        6 | 7 => {
            let id = files[*rng.pick(&ids)].clone();
            files.insert((*rng.pick(&ids)).clone(), id);
        }
        // Entries that are moved, doubled or lost.
        8 => {
            let folder = rng.pick(&paths).parent().unwrap().to_path_buf();
            let data = files[&path].clone();
            files.insert(folder.join(path.file_name().unwrap()), data);
        }
        9 => {
            files.remove(&path);
        }
        // A whole folder is lost.
        10 => {
            let folder = path.parent().unwrap().to_path_buf();
            if folder != Path::new("") {
                files.retain(|p, _| !p.starts_with(&folder));
            }
        }
        // Things that do not belong there.
        _ => {
            let folder = rng.pick(&paths).parent().unwrap().to_path_buf();
            let name = *rng.pick(&[
                ".flk",
                ".flks",
                "AAAA.flk",
                "x (1).flk",
                "dir.id",
                "name.flk",
                "contents.flk",
                "vault.json",
                "rekey.json",
                "é.flk",
                "AAAA.flk/dir.id",
                "AAAA.flks/name.flk",
            ]);
            let mut data = files[&path].clone();
            data.truncate(1000);
            files.insert(folder.join(name), data);
        }
    }
    true
}

/// Everything that can be read, by path; `None` where reading or listing fails.
fn read_all(vault: &Vault) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut folders = vec![(String::new(), 0)];
    while let Some((dir, depth)) = folders.pop() {
        assert!(depth < 20 && out.len() < 5_000, "folders never end");
        let Ok(entries) = vault.list(if dir.is_empty() { "/" } else { &dir }) else {
            out.insert(format!("{dir}/"), None);
            continue;
        };
        for entry in entries {
            let path = format!("{dir}/{}", entry.name);
            let upper = path.to_uppercase();
            let _ = vault.find(&upper);
            match entry.kind {
                EntryKind::Dir => folders.push((path, depth + 1)),
                EntryKind::File => {
                    out.insert(path.clone(), read(vault, &path).ok());
                }
            }
        }
    }
    out
}

/// One damaged vault, and one or two things a user may do with it.
fn vault_case(rng: &mut Rng) {
    let t = template();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("vault");
    let mut files = t.vault.clone();
    let mut structure = false;
    for _ in 0..1 + rng.below(3) {
        structure |= damage(rng, &mut files);
    }
    // Some damage turns a folder into a file; whichever is written first wins.
    let clashes: Vec<PathBuf> = files
        .keys()
        .filter(|p| p.ancestors().skip(1).any(|a| files.contains_key(a)))
        .cloned()
        .collect();
    files.retain(|p, _| !clashes.contains(p));
    store(&root, &files);
    let config_spoilt = [CONFIG_FILE, BACKUP_FILE]
        .iter()
        .all(|f| files.get(Path::new(f)) != t.vault.get(Path::new(f)));
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("precious"), b"precious").unwrap();

    let genuine = |data: &[u8]| t.contents.values().any(|c| c == data);
    match VaultConfig::load(&root) {
        // Damage may demand hours of work; that is refused elsewhere or slow by design.
        Ok(config) if config.kdf != KDF => return,
        _ => {}
    }
    let recovery = RecoveryKey::from_bytes_for_test(SECRET);
    let opened = if rng.below(4) == 0 {
        Vault::unlock_with_recovery_key(&root, &recovery)
    } else {
        Vault::unlock(&root, PASSWORD)
    };
    let Ok(mut vault) = opened else { return };

    let before = read_all(&vault);
    for (path, data) in &before {
        if let Some(name) = path.rsplit('/').next().filter(|n| !n.is_empty()) {
            assert!(t.names.contains(name), "made-up name {name}");
        }
        assert!(
            data.as_deref().is_none_or(genuine),
            "made-up contents in {path}"
        );
    }
    let check = vault.check_contents(&mut |_| true).unwrap();
    assert!(
        !check.problems.is_empty() || before.values().all(Option::is_some),
        "damage not reported"
    );

    let some_path = |rng: &mut Rng| {
        let known: Vec<&String> = t.contents.keys().chain(&t.dirs).collect();
        (*rng.pick(&known)).clone()
    };
    // What was done to the vault before, on purpose.
    let mut done = Vec::new();
    for _ in 0..1 + rng.below(2) {
        let action = rng.below(7);
        done.push(action);
        match action {
            0 => {
                let out = tmp.path().join("out");
                let _ = vault.export("/", &out);
                for (path, data) in load(tmp.path()) {
                    if path.starts_with("out") && !path.ends_with("EMPTY") {
                        assert!(genuine(&data), "exported made-up contents: {path:?}");
                    }
                }
                let _ = fs::remove_dir_all(out);
            }
            1 => {
                let dest = tmp.path().join("backup");
                if !dest.exists() {
                    store(&dest, &t.backup);
                }
                let result = vault.back_up(&dest, &mut |_| true);
                if config_spoilt {
                    return check_outside(&outside); // no good copy to compare with
                }
                let backup = Vault::unlock(&dest, PASSWORD)
                    .or_else(|_| Vault::unlock(&dest, b"new"))
                    .expect("the backup still opens");
                let saved = read_all(&backup);
                assert!(saved.values().flatten().all(|d| genuine(d)));
                if !structure && done == [1] {
                    // Only contents were damaged: the backup has all good ones.
                    result.unwrap();
                    for (path, data) in &t.contents {
                        let kept = saved.get(path).and_then(Option::as_ref);
                        // Contents swapped with those of another file count as good.
                        assert!(kept.is_some_and(|k| k == data || genuine(k)), "{path}");
                    }
                }
            }
            2 => {
                let now = read_all(&vault);
                match vault.replace_keys(b"new", &mut |_| true) {
                    Ok(report) if report.recovery.is_some() => {
                        assert!(now == read_all(&vault), "lost in replacing the keys");
                    }
                    _ => assert!(now == read_all(&vault), "failed, but changed something"),
                }
            }
            3 => {
                let path = some_path(rng);
                let now = read_all(&vault);
                // Whether it was written, other files stay as they were.
                let written = write(&vault, &path, b"written").is_ok();
                let mut after = read_all(&vault);
                if written {
                    assert_eq!(read(&vault, &path).unwrap(), b"written");
                }
                if !structure {
                    after.remove(&path);
                    let mut now = now;
                    now.remove(&path);
                    assert!(now == after, "writing {path} changed something else");
                }
                return check_outside(&outside);
            }
            4 => {
                let _ = vault.remove(&some_path(rng));
            }
            5 => {
                let (from, to) = (some_path(rng), some_path(rng));
                let _ = vault.rename_with(&from, &to, rng.below(2) == 0);
            }
            _ => {
                let source = outside.join("precious");
                let _ = vault.import_replacing(&source, &some_path(rng));
                let _ = vault.set_times(&some_path(rng), None, None, Some(SystemTime::now()));
                for data in read_all(&vault).values().flatten() {
                    assert!(genuine(data) || data == b"precious");
                }
                return check_outside(&outside);
            }
        }
        for data in read_all(&vault).values().flatten() {
            assert!(genuine(data));
        }
    }
    check_outside(&outside);
}

fn check_outside(outside: &Path) {
    assert_eq!(fs::read(outside.join("precious")).unwrap(), b"precious");
    assert_eq!(fs::read_dir(outside).unwrap().count(), 1);
}

/// A file whose change was interrupted, with file and journal damaged on top.
fn journal_case(rng: &mut Rng) {
    let tmp = tempfile::tempdir().unwrap();
    let (key, path, journals) = ([5; 32], tmp.path().join("f"), tmp.path().join("j"));
    let len = rng.below(4) * CHUNK_LEN + rng.below(2) * rng.below(CHUNK_LEN);
    let mut now = rng.bytes(len);
    let mut versions = vec![now.clone()];
    let mut file = VaultFile::create(&key, &path, &journals).unwrap();
    file.write_at(0, &now).unwrap();
    file.sync().unwrap();
    // The bytes on disk after each change, taken while the file is open.
    let mut states = Vec::new();
    for _ in 0..1 + rng.below(3) {
        let at = rng.below(now.len() + 1);
        let size = 1 + rng.below(CHUNK_LEN);
        let data = rng.bytes(size);
        file.write_at(at as u64, &data).unwrap();
        now.resize(now.len().max(at + data.len()), 0);
        now[at..at + data.len()].copy_from_slice(&data);
        versions.push(now.clone());
        let journal = fs::read_dir(&journals)
            .ok()
            .and_then(|mut d| d.next())
            .map(|j| {
                (
                    j.as_ref().unwrap().file_name(),
                    fs::read(j.unwrap().path()).unwrap(),
                )
            });
        states.push((fs::read(&path).unwrap(), journal));
    }
    drop(file);

    let (mut sealed, journal) = rng.pick(&states).clone();
    let (other_file, other_journal) = rng.pick(&states).clone();
    let place = tmp.path().join("damaged");
    let journals = place.join("j");
    fs::create_dir_all(&journals).unwrap();
    if let Some((name, mut data)) = journal {
        let other = other_journal.map(|(_, d)| d).unwrap_or_default();
        for _ in 0..rng.below(3) {
            mutate(rng, &mut data, &[&other, &sealed]);
        }
        fs::write(journals.join(name), data).unwrap();
    }
    for _ in 0..rng.below(3) {
        mutate(rng, &mut sealed, &[&other_file]);
    }
    let path = place.join("f");
    fs::write(&path, sealed).unwrap();

    for _ in 0..2 {
        let Ok(mut file) = VaultFile::open(&key, &path, &journals) else {
            return;
        };
        // Every chunk that can be read is that chunk of some version.
        for start in (0..file.len()).step_by(CHUNK_LEN) {
            let size = (file.len() - start).min(CHUNK_LEN as u64) as usize;
            let mut chunk = vec![0; size];
            if file.read_at(start, &mut chunk).is_ok() {
                let start = start as usize;
                assert!(
                    versions
                        .iter()
                        .any(|v| v.get(start..start + size) == Some(&chunk[..])),
                    "made-up chunk at {start}"
                );
            }
        }
        if rng.below(2) == 0 {
            // Using the damaged file further must not crash either.
            let at = rng.below(file.len() as usize + 1) as u64;
            let _ = file.write_at(at, b"more");
            let _ = file.set_len(at);
            let _ = file.sync();
            return;
        }
    }
}

/// Every parser of a small file or typed text, fed nonsense that starts out
/// as something real.
fn parser_case(rng: &mut Rng) {
    let t = template();
    let tmp = tempfile::tempdir().unwrap();
    let json = &t.vault[Path::new(CONFIG_FILE)];
    let rekey = br#"{"earlier_roots":["AB/0123456789ABCDEFGHJKMNPQRSTVWX"],"pending":{"old":["AB/0123456789ABCDEFGHJKMNPQRSTVWX"],"new":[]}}"#.to_vec();
    let backup = br#"{"note":"x","completed":18446744073709551615}"#.to_vec();
    let tokens: [&[u8]; 12] = [
        b"[",
        b"{",
        b"}",
        b"\"",
        b",",
        b"null",
        b"-1",
        b"1e999",
        b"99999999999999999999",
        b"\\ud800",
        b"\xff",
        b"\0",
    ];
    for (name, text) in [
        (CONFIG_FILE, json),
        ("rekey.json", &rekey),
        ("backup.json", &backup),
    ] {
        let mut data = text.clone();
        for _ in 0..1 + rng.below(3) {
            if rng.below(2) == 0 {
                mutate(rng, &mut data, &[json, &rekey]);
            } else {
                let at = rng.below(data.len() + 1);
                let token = rng.pick(&tokens).repeat(1 + rng.below(2) * rng.below(2000));
                data.splice(at..at, token);
            }
        }
        fs::write(tmp.path().join(name), data).unwrap();
    }
    if let Ok(config) = VaultConfig::load(tmp.path()) {
        if config.kdf == KDF {
            // Whatever else changed, only the right key opens the slots.
            if let Ok(master) = config.open_with_password(PASSWORD) {
                let real = VaultConfig::load_bytes_for_test(json);
                let real = real.open_with_password(PASSWORD).unwrap();
                assert_eq!(master.as_bytes(), real.as_bytes());
            }
            assert!(config.open_with_password(b"other").is_err());
        }
    }
    let _ = Vault::backup_time(tmp.path());

    let key = RecoveryKey::from_bytes_for_test(SECRET);
    let shown = key.to_display_string();
    let mut typed = shown.as_bytes().to_vec();
    mutate(rng, &mut typed, &[&shown.as_bytes().to_vec()]);
    let typed = String::from_utf8_lossy(&typed);
    if let Ok(parsed) = RecoveryKey::parse(&typed) {
        // One changed letter is always noticed; more are, all but 1 in 2^20 times.
        let differ = typed.len() == shown.len()
            && typed
                .bytes()
                .zip(shown.bytes())
                .filter(|(a, b)| a != b)
                .count()
                == 1;
        assert!(parsed == key || !differ, "typo not noticed: {typed}");
    }

    let names_key = [9; 64];
    let names::StoredName::Plain(stored) =
        names::encrypt_name(&names_key, "id", "Annual report.docx").unwrap()
    else {
        unreachable!()
    };
    let mut bytes = stored.clone().into_bytes();
    mutate(rng, &mut bytes, &[&rekey]);
    let changed = String::from_utf8_lossy(&bytes);
    if let Ok(name) = names::decrypt_name(&names_key, "id", &changed) {
        assert_eq!((name.as_str(), &*changed), ("Annual report.docx", &*stored));
    }
}

#[test]
fn random_damage_to_vaults() {
    fuzz(300, vault_case);
}

#[test]
fn random_damage_to_interrupted_files() {
    fuzz(150, journal_case);
}

#[test]
fn random_damage_to_small_files_and_typed_keys() {
    fuzz(2000, parser_case);
}

#[test]
#[ignore = "long; run it after changing how anything is read from disk"]
fn fuzz_vaults() {
    fuzz(20_000, vault_case);
}

#[test]
#[ignore = "long; run it after changing how anything is read from disk"]
fn fuzz_interrupted_files() {
    fuzz(20_000, journal_case);
}

#[test]
#[ignore = "long; run it after changing how anything is read from disk"]
fn fuzz_small_files() {
    fuzz(100_000, parser_case);
}
