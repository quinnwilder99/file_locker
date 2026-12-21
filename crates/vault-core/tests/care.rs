//! Checking a vault and backing it up.

use std::fs;
use std::path::{Path, PathBuf};

use vault_core::{BackupReport, CheckReport, Error, KdfParams, Vault};

const TEST_KDF: KdfParams = KdfParams {
    memory_kib: 8,
    iterations: 1,
    parallelism: 1,
};

struct Setup {
    tmp: tempfile::TempDir,
    vault: Vault,
}

/// A vault with a few files, one of them deep and long-named.
fn setup() -> Setup {
    let tmp = tempfile::tempdir().unwrap();
    let (vault, _) = Vault::create(&tmp.path().join("vault"), b"pw", TEST_KDF).unwrap();
    vault.create_dir("/Docs").unwrap();
    vault
        .create_dir(&format!("/Docs/{}", "d".repeat(200)))
        .unwrap();
    vault.create_dir("/Empty").unwrap();
    for (path, size) in files() {
        put(&vault, &path, &vec![size as u8 | 1; size]);
    }
    Setup { tmp, vault }
}

fn files() -> Vec<(String, usize)> {
    vec![
        ("/a.txt".into(), 5),
        ("/Docs/big.bin".into(), 200_000),
        (format!("/Docs/{}/deep.txt", "d".repeat(200)), 70_000),
        (format!("/Docs/{}.txt", "n".repeat(200)), 10),
    ]
}

fn put(vault: &Vault, path: &str, data: &[u8]) {
    let mut file = vault
        .open_file(path)
        .or_else(|_| vault.create_file(path))
        .unwrap();
    file.set_len(0).unwrap();
    file.write_at(0, data).unwrap();
}

fn get(vault: &Vault, path: &str) -> Vec<u8> {
    let mut file = vault.open_file(path).unwrap();
    let mut data = vec![0; file.len() as usize];
    file.read_at(0, &mut data).unwrap();
    data
}

fn check(vault: &Vault) -> CheckReport {
    vault.check_contents(&mut |_| true).unwrap()
}

impl Setup {
    fn root(&self) -> PathBuf {
        self.tmp.path().join("vault")
    }

    fn dest(&self) -> PathBuf {
        self.tmp.path().join("backup")
    }

    fn back_up(&self) -> BackupReport {
        self.vault.back_up(&self.dest(), &mut |_| true).unwrap()
    }

    /// The backup, opened like any vault, holds exactly what the vault does.
    fn assert_backup_is_equal(&self) {
        let backup = Vault::unlock(&self.dest(), b"pw").unwrap();
        assert_eq!(check(&backup).problems, vec![]);
        assert_eq!(listing(&backup, ""), listing(&self.vault, ""));
    }
}

/// Every path with its contents and modification time.
fn listing(vault: &Vault, dir: &str) -> Vec<(String, Vec<u8>, Option<std::time::SystemTime>)> {
    let mut out = Vec::new();
    for entry in vault.list(if dir.is_empty() { "/" } else { dir }).unwrap() {
        let path = format!("{dir}/{}", entry.name);
        if entry.size.is_none() {
            out.push((path.clone(), Vec::new(), None));
            out.extend(listing(vault, &path));
        } else {
            out.push((path.clone(), get(vault, &path), Some(entry.modified)));
        }
    }
    out
}

/// The largest encrypted file: the one behind /Docs/big.bin.
fn big_file(root: &Path) -> PathBuf {
    fn walk(dir: &Path, best: &mut (u64, PathBuf)) {
        for item in fs::read_dir(dir).unwrap().flatten() {
            let meta = item.metadata().unwrap();
            if meta.is_dir() {
                walk(&item.path(), best);
            } else if meta.len() > best.0 {
                *best = (meta.len(), item.path());
            }
        }
    }
    let mut best = (0, PathBuf::new());
    walk(root, &mut best);
    best.1
}

fn flip_a_bit(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(path, bytes).unwrap();
}

#[test]
fn a_healthy_vault_has_no_problems() {
    let s = setup();
    let mut last = vault_core::Progress::default();
    let report = s
        .vault
        .check_contents(&mut |p| {
            last = p.clone();
            true
        })
        .unwrap();
    assert_eq!(report.problems, vec![]);
    assert_eq!((report.files, report.folders), (4, 3));
    assert_eq!(last.done, last.total);
    assert_eq!(report.bytes, last.total);
    assert!(!report.cancelled && report.repaired.is_empty());
}

#[test]
fn damage_is_reported_by_name_and_does_not_stop_the_check() {
    let s = setup();
    flip_a_bit(&big_file(&s.root()));
    let report = check(&s.vault);
    assert_eq!(report.files, 4);
    let paths: Vec<_> = report.problems.iter().map(|p| p.path.as_str()).collect();
    assert_eq!(paths, ["/Docs/big.bin"]);

    // A file that is none of ours, as sync programs make, spoils nothing else.
    let copy = big_file(&s.root()).with_file_name("conflicted copy.flk");
    fs::write(copy, b"?").unwrap();
    let report = check(&s.vault);
    assert_eq!((report.files, report.problems.len()), (4, 2));
}

#[test]
fn lost_folders_are_reported() {
    let s = setup();
    // The folder's ID is what leads to its contents.
    let docs = big_file(&s.root()).parent().unwrap().to_path_buf();
    fs::remove_dir_all(&docs).unwrap();
    let report = check(&s.vault);
    assert!(report
        .problems
        .iter()
        .any(|p| p.path == "/Docs" && p.what.contains("missing")));
    // What was inside Docs' subfolder is still stored, but unreachable.
    assert!(report
        .problems
        .iter()
        .any(|p| p.path.is_empty() && p.what.contains("1 items in 1 folders")));
}

#[test]
fn a_damaged_vault_json_is_restored() {
    for file in ["vault.json", "vault.json.bak"] {
        let s = setup();
        let good = fs::read(s.root().join(file)).unwrap();
        fs::write(s.root().join(file), b"{ damaged").unwrap();
        let vault = Vault::unlock(&s.root(), b"pw").unwrap();
        let report = check(&vault);
        assert_eq!(report.repaired.len(), 1);
        assert_eq!(fs::read(s.root().join(file)).unwrap(), good);
    }
}

#[test]
fn a_backup_follows_the_vault() {
    let s = setup();
    let first = s.back_up();
    assert_eq!((first.copied, first.unchanged, first.removed), (4, 0, 0));
    assert!(Vault::backup_time(&s.dest()).is_some());
    s.assert_backup_is_equal();

    let again = s.back_up();
    assert_eq!((again.copied, again.unchanged, again.removed), (0, 4, 0));

    // Change, add, delete, rename, move, and swap a file for a folder.
    put(&s.vault, "/Docs/big.bin", &[7; 100_000]);
    put(&s.vault, "/new.txt", b"new");
    s.vault.remove("/a.txt").unwrap();
    s.vault.create_dir("/a.txt").unwrap();
    put(&s.vault, "/a.txt/inside", b"x");
    s.vault.remove("/Empty").unwrap();
    put(&s.vault, "/Empty", b"a file now");
    s.vault.rename("/Docs", "/Papers").unwrap();
    let report = s.back_up();
    assert_eq!(report.check.problems, vec![]);
    assert!(report.removed > 0 && report.kept == 0);
    s.assert_backup_is_equal();
    assert_eq!(s.back_up().removed, 0);
}

#[test]
fn a_change_that_keeps_size_and_date_is_backed_up() {
    let s = setup();
    s.back_up();
    let before = s.vault.stat("/Docs/big.bin").unwrap().modified;
    put(&s.vault, "/Docs/big.bin", &[9; 200_000]);
    s.vault
        .set_times("/Docs/big.bin", None, None, Some(before))
        .unwrap();
    assert_eq!(s.back_up().copied, 1);
    s.assert_backup_is_equal();
}

#[test]
fn damage_never_replaces_a_good_copy() {
    let s = setup();
    s.back_up();
    let good = get(&s.vault, "/Docs/big.bin");
    flip_a_bit(&big_file(&s.root()));
    s.vault.remove("/a.txt").unwrap();
    let report = s.back_up();
    assert_eq!(report.check.problems.len(), 1);
    // With problems in the vault, nothing is removed from the backup either.
    assert_eq!((report.removed, report.kept), (0, 1));
    let backup = Vault::unlock(&s.dest(), b"pw").unwrap();
    assert_eq!(get(&backup, "/Docs/big.bin"), good);
    assert_eq!(check(&backup).problems, vec![]);
}

#[test]
fn damage_in_the_backup_is_put_right() {
    let s = setup();
    s.back_up();
    flip_a_bit(&big_file(&s.dest()));
    assert_eq!(s.back_up().copied, 1);
    s.assert_backup_is_equal();
}

#[test]
fn an_emptied_vault_does_not_empty_its_backup() {
    let s = setup();
    for i in 0..30 {
        put(&s.vault, &format!("/{i}"), b"text");
    }
    s.back_up();
    for i in 0..30 {
        s.vault.remove(&format!("/{i}")).unwrap();
    }
    let report = s.back_up();
    assert_eq!((report.removed, report.kept), (0, 30));
    let backup = Vault::unlock(&s.dest(), b"pw").unwrap();
    assert_eq!(get(&backup, "/7"), b"text");
}

#[test]
fn stopping_a_backup_leaves_it_usable() {
    let s = setup();
    for stop_after in 0..12 {
        let mut calls = 0;
        let report = s
            .vault
            .back_up(&s.dest(), &mut |_| {
                calls += 1;
                calls <= stop_after
            })
            .unwrap();
        if report.check.cancelled {
            assert_eq!(Vault::backup_time(&s.dest()), None);
            Vault::unlock(&s.dest(), b"pw").unwrap().list("/").unwrap();
        }
    }
    s.back_up();
    s.assert_backup_is_equal();
}

#[test]
fn backups_never_overwrite_anything_else() {
    let s = setup();
    let refused = |dest: &Path| s.vault.back_up(dest, &mut |_| true).unwrap_err();

    let other = s.tmp.path().join("other");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("thesis.doc"), b"text").unwrap();
    assert!(matches!(refused(&other), Error::AlreadyExists(_)));

    // Inside the vault, around it, or the vault itself.
    assert!(matches!(refused(&s.root()), Error::NotAllowed(_)));
    assert!(matches!(refused(&s.root().join("d")), Error::NotAllowed(_)));
    assert!(matches!(refused(s.tmp.path()), Error::NotAllowed(_)));
    // The same for folders that do not exist yet, which must not be created.
    for new in ["new", "new/deeper", "d/new", "../other/../vault/new"] {
        let new = s.root().join(new);
        assert!(matches!(refused(&new), Error::NotAllowed(_)), "{new:?}");
        assert!(!new.exists());
    }
    assert!(!s.root().join("new").exists());

    // A copy of the vault that is not a backup: someone may work in it.
    let copy = s.tmp.path().join("copy");
    s.back_up();
    fs::rename(s.dest(), &copy).unwrap();
    fs::remove_file(copy.join("backup.json")).unwrap();
    assert!(matches!(refused(&copy), Error::AlreadyExists(_)));

    // The backup of another vault.
    let (second, _) = Vault::create(&s.tmp.path().join("second"), b"pw", TEST_KDF).unwrap();
    second.back_up(&s.dest(), &mut |_| true).unwrap();
    assert!(matches!(refused(&s.dest()), Error::NotAllowed(_)));
}

#[test]
fn a_new_password_reaches_the_backup() {
    let mut s = setup();
    s.back_up();
    s.vault.change_password(b"new").unwrap();
    s.back_up();
    assert!(Vault::unlock(&s.dest(), b"pw").is_err());
    Vault::unlock(&s.dest(), b"new").unwrap();
}
