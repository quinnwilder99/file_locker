//! Replacing the recovery key, and replacing all keys.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use vault_core::{Error, KdfParams, KeysReplaced, RecoveryKey, Vault};

const TEST_KDF: KdfParams = KdfParams {
    memory_kib: 8,
    iterations: 1,
    parallelism: 1,
};

struct Setup {
    tmp: tempfile::TempDir,
    vault: Vault,
    recovery: RecoveryKey,
}

type Listing = Vec<(String, u64, SystemTime)>;

/// Empty, small, exactly one chunk and larger files, long names, and folders.
fn setup() -> Setup {
    let tmp = tempfile::tempdir().unwrap();
    let (vault, recovery) = Vault::create(&tmp.path().join("vault"), b"old pw", TEST_KDF).unwrap();
    let long = "d".repeat(200);
    vault.create_dir("/Docs").unwrap();
    vault.create_dir(&format!("/Docs/{long}")).unwrap();
    vault.create_dir("/Empty").unwrap();
    put(&vault, "/nothing", 0);
    put(&vault, "/a.txt", 5);
    put(&vault, "/Docs/chunk.bin", 64 * 1024);
    put(&vault, "/Docs/big.bin", 200_000);
    put(&vault, &format!("/Docs/{long}/deep.txt"), 70_000);
    put(&vault, &format!("/Docs/{}.txt", "n".repeat(200)), 10);
    let day = Duration::from_secs(86_400);
    for (i, (path, ..)) in listing(&vault, "").into_iter().rev().enumerate() {
        let then = SystemTime::UNIX_EPOCH + day * (10_000 + i as u32);
        vault.set_times(&path, None, None, Some(then)).unwrap();
    }
    Setup {
        tmp,
        vault,
        recovery,
    }
}

fn put(vault: &Vault, path: &str, size: usize) {
    let mut file = vault
        .open_file(path)
        .or_else(|_| vault.create_file(path))
        .unwrap();
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8 ^ size as u8).collect();
    file.set_len(0).unwrap();
    file.write_at(0, &data).unwrap();
}

/// Every path with a hash of its contents, and its date.
fn listing(vault: &Vault, dir: &str) -> Listing {
    let mut out = Vec::new();
    for entry in vault.list(if dir.is_empty() { "/" } else { dir }).unwrap() {
        let path = format!("{dir}/{}", entry.name);
        if entry.size.is_none() {
            out.push((path.clone(), 0, entry.modified));
            out.extend(listing(vault, &path));
        } else {
            let mut file = vault.open_file(&path).unwrap();
            let mut data = vec![0; file.len() as usize];
            file.read_at(0, &mut data).unwrap();
            let mut hash = std::hash::DefaultHasher::new();
            std::hash::Hasher::write(&mut hash, &data);
            out.push((path, std::hash::Hasher::finish(&hash), entry.modified));
        }
    }
    out
}

/// Every file on disk below `root`, by relative path.
fn on_disk(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for item in fs::read_dir(dir).unwrap().flatten() {
            let path = item.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let data = fs::read(&path).unwrap();
                out.insert(path.strip_prefix(root).unwrap().into(), data);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// Storage folders on disk, as `XX/YYYY`.
fn storages(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for outer in fs::read_dir(root.join("d")).unwrap().flatten() {
        for inner in fs::read_dir(outer.path()).unwrap().flatten() {
            out.push(format!(
                "{}/{}",
                outer.file_name().to_string_lossy(),
                inner.file_name().to_string_lossy()
            ));
        }
    }
    out.sort();
    out
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for item in fs::read_dir(from).unwrap().flatten() {
        let target = to.join(item.file_name());
        if item.path().is_dir() {
            copy_dir(&item.path(), &target);
            let modified = item.metadata().unwrap().modified().unwrap();
            // Keeps the dates of the vault's folders.
            use std::os::windows::fs::OpenOptionsExt;
            let mut options = fs::OpenOptions::new();
            options.access_mode(0x100).custom_flags(0x0200_0000);
            let dir = options.open(&target).unwrap();
            dir.set_modified(modified).unwrap();
        } else if !item.file_name().to_string_lossy().ends_with(".tmp") {
            fs::copy(item.path(), &target).unwrap();
        }
    }
}

fn problems(vault: &Vault) -> Vec<String> {
    let report = vault.check_contents(&mut |_| true).unwrap();
    report.problems.into_iter().map(|p| p.what).collect()
}

impl Setup {
    fn root(&self) -> PathBuf {
        self.tmp.path().join("vault")
    }

    fn replace(&mut self) -> KeysReplaced {
        let report = self.vault.replace_keys(b"new pw", &mut |_| true).unwrap();
        assert!(report.recovery.is_some() && !report.leftovers);
        report
    }

    /// Copies of the vault as it was at every step of replacing its keys,
    /// as if File Locker had been killed there.
    fn interrupted_copies(&mut self) -> Vec<PathBuf> {
        let (root, copies) = (self.root(), self.tmp.path().join("copies"));
        let mut made = Vec::new();
        let report = self
            .vault
            .replace_keys(b"new pw", &mut |_| {
                let copy = copies.join(made.len().to_string());
                copy_dir(&root, &copy);
                made.push(copy);
                true
            })
            .unwrap();
        assert!(report.recovery.is_some());
        made
    }
}

#[test]
fn a_new_recovery_key_replaces_the_old_one() {
    let mut s = setup();
    let before = listing(&s.vault, "");
    let new = s.vault.replace_recovery_key().unwrap();
    assert!(matches!(
        Vault::unlock_with_recovery_key(&s.root(), &s.recovery),
        Err(Error::WrongRecoveryKey)
    ));
    // The spare copy must not keep the old one either.
    fs::write(s.root().join("vault.json"), b"damaged").unwrap();
    assert!(Vault::unlock_with_recovery_key(&s.root(), &s.recovery).is_err());
    let vault = Vault::unlock_with_recovery_key(&s.root(), &new).unwrap();
    assert_eq!(listing(&vault, ""), before);
    Vault::unlock(&s.root(), b"old pw").unwrap();
}

#[test]
fn everything_is_encrypted_anew() {
    let mut s = setup();
    let before = listing(&s.vault, "");
    let old_disk = on_disk(&s.root());
    let old_storages = storages(&s.root());
    let report = s.replace();
    assert_eq!(report.files, 6);

    // The same vault object goes on working, and so do both new keys.
    assert_eq!(listing(&s.vault, ""), before);
    assert_eq!(problems(&s.vault), [""; 0]);
    let by_password = Vault::unlock(&s.root(), b"new pw").unwrap();
    assert_eq!(listing(&by_password, ""), before);
    let recovery = report.recovery.unwrap();
    Vault::unlock_with_recovery_key(&s.root(), &recovery).unwrap();
    put(&s.vault, "/later.txt", 100);

    // The old ones do not, not even through the spare vault.json.
    for damaged in [false, true] {
        if damaged {
            fs::write(s.root().join("vault.json"), b"damaged").unwrap();
        }
        let old = Vault::unlock(&s.root(), b"old pw");
        assert!(matches!(old, Err(Error::WrongPassword)));
        let old = Vault::unlock_with_recovery_key(&s.root(), &s.recovery);
        assert!(matches!(old, Err(Error::WrongRecoveryKey)));
    }

    // Nothing of the old files is left: no folder, name, file key or chunk.
    let new_disk = on_disk(&s.root());
    let new_storages = storages(&s.root());
    assert_eq!(new_storages.len(), old_storages.len());
    assert!(old_storages.iter().all(|o| !new_storages.contains(o)));
    for (path, old) in &old_disk {
        assert!(
            !new_disk.contains_key(path)
                || path.starts_with("vault.json")
                || !path.starts_with("d")
        );
        // (The start of vault.json is always the same.)
        let stored = if path.starts_with("d") { &old[..] } else { &[] };
        for part in stored.chunks(4096).filter(|c| c.len() >= 32) {
            assert!(new_disk.values().all(|new| !contains(new, &part[..32])));
        }
    }

    // Someone with the old vault.json, and so the old master key, finds nothing.
    let stolen = &old_disk[Path::new("vault.json")];
    fs::write(s.root().join("vault.json"), stolen).unwrap();
    let thief = Vault::unlock(&s.root(), b"old pw").unwrap();
    assert!(thief.list("/").unwrap().is_empty());
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn killed_at_any_step() {
    let mut s = setup();
    let before = listing(&s.vault, "");
    let count = storages(&s.root()).len();
    let copies = s.interrupted_copies();
    let (mut old_side, mut new_side) = (0, 0);
    for copy in &copies {
        // Exactly one of the passwords opens it, and everything is there.
        let mut vault = match Vault::unlock(copy, b"old pw") {
            Ok(vault) => {
                old_side += 1;
                assert!(Vault::unlock(copy, b"new pw").is_err());
                assert_eq!(problems(&vault).len(), 1, "says it was interrupted");
                vault
            }
            Err(_) => {
                new_side += 1;
                let vault = Vault::unlock(copy, b"new pw").unwrap();
                assert_eq!(problems(&vault), [""; 0]);
                // Unlocking finished the job.
                assert_eq!(storages(copy).len(), count);
                vault
            }
        };
        assert_eq!(listing(&vault, ""), before);

        // Another attempt succeeds and tidies up after the first.
        let report = vault.replace_keys(b"newer pw", &mut |_| true).unwrap();
        assert!(report.recovery.is_some());
        let vault = Vault::unlock(copy, b"newer pw").unwrap();
        assert_eq!(listing(&vault, ""), before);
        assert_eq!(problems(&vault), [""; 0]);
        assert_eq!(storages(copy).len(), count);
    }
    assert!(old_side > 10 && new_side >= count, "{old_side} {new_side}");
}

#[test]
fn killed_between_vault_json_and_its_spare() {
    let mut s = setup();
    let before = listing(&s.vault, "");
    let old_config = fs::read(s.root().join("vault.json")).unwrap();
    let copies = s.interrupted_copies();
    // The first step after the switch: no old folder is deleted yet.
    let copy = copies
        .iter()
        .find(|c| Vault::check(c).is_ok() && fs::read(c.join("vault.json")).unwrap() != old_config)
        .unwrap();
    fs::write(copy.join("vault.json.bak"), &old_config).unwrap();
    assert!(Vault::unlock(copy, b"old pw").is_err());
    let vault = Vault::unlock(copy, b"new pw").unwrap();
    assert_eq!(listing(&vault, ""), before);
    assert_eq!(
        fs::read(copy.join("vault.json")).unwrap(),
        fs::read(copy.join("vault.json.bak")).unwrap()
    );
}

#[test]
fn old_files_are_kept_if_new_ones_are_missing() {
    let mut s = setup();
    let old_storages = storages(&s.root());
    let copies = s.interrupted_copies();
    let count = old_storages.len();
    // Switched, and the old files still there; say a sync program or a
    // failing disk then lost a folder of the new ones.
    let copy = copies
        .iter()
        .find(|c| Vault::unlock_is_new(c) && storages(c).len() == count * 2)
        .unwrap();
    let lost = storages(copy)
        .into_iter()
        .filter(|n| !old_storages.contains(n))
        .find(|n| fs::read_dir(copy.join("d").join(n)).unwrap().count() == 4)
        .unwrap();
    fs::remove_dir_all(copy.join("d").join(lost)).unwrap();
    let vault = Vault::unlock(copy, b"new pw").unwrap();
    assert!(!problems(&vault).is_empty());
    let left = storages(copy);
    assert!(old_storages.iter().all(|o| left.contains(o)));
}

trait IsNew {
    fn unlock_is_new(root: &Path) -> bool;
}

impl IsNew for Vault {
    /// Whether the vault has switched, told without unlocking (and so tidying) it.
    fn unlock_is_new(root: &Path) -> bool {
        let old: PathBuf = root.parent().unwrap().join("0").join("vault.json");
        fs::read(root.join("vault.json")).unwrap() != fs::read(old).unwrap()
    }
}

#[test]
fn stopping_leaves_the_vault_as_it_was() {
    let mut s = setup();
    let mut before = on_disk(&s.root());
    for stop_after in 0.. {
        let mut calls = 0;
        let report = s
            .vault
            .replace_keys(b"new pw", &mut |_| {
                calls += 1;
                calls <= stop_after
            })
            .unwrap();
        if !report.cancelled {
            assert!(stop_after > 10);
            break;
        }
        assert!(report.recovery.is_none());
        let mut after = on_disk(&s.root());
        after.remove(Path::new("rekey.json"));
        before.remove(Path::new("rekey.json"));
        assert!(after == before, "stopped after {stop_after}");
        assert_eq!(problems(&s.vault), [""; 0]);
    }
}

#[test]
fn a_damaged_vault_is_left_alone() {
    let mut s = setup();
    let (path, mut data) = on_disk(&s.root())
        .into_iter()
        .max_by_key(|(_, data)| data.len())
        .unwrap();
    data[100_000] ^= 1;
    fs::write(s.root().join(path), data).unwrap();
    let before = storages(&s.root());
    let report = s.vault.replace_keys(b"new pw", &mut |_| true).unwrap();
    assert!(report.recovery.is_none());
    assert_eq!(report.problems.len(), 1);
    assert_eq!(report.problems[0].path, "/Docs/big.bin");
    assert_eq!(storages(&s.root()), before);
    Vault::unlock(&s.root(), b"old pw").unwrap();
    // Without the damaged file it works.
    s.vault.remove("/Docs/big.bin").unwrap();
    s.replace();
}

#[test]
fn a_vault_open_elsewhere_is_refused() {
    let mut s = setup();
    let before = on_disk(&s.root());
    // However its path is spelled.
    let other_spelling = PathBuf::from(s.root().to_string_lossy().to_uppercase());
    let other = Vault::unlock(&other_spelling, b"old pw").unwrap();
    for _ in 0..2 {
        let refused = s.vault.replace_keys(b"new pw", &mut |_| true);
        assert!(matches!(refused, Err(Error::InUse)));
    }
    assert!(on_disk(&s.root()) == before);
    drop(other);

    // While keys are being replaced, nothing else can open the vault or
    // replace them too.
    let root = s.root();
    let mut tried = 0;
    let report = s.vault.replace_keys(b"new pw", &mut |_| {
        for password in [b"old pw", b"new pw"] {
            assert!(Vault::unlock(&root, password).is_err());
        }
        tried += 1;
        true
    });
    assert!(report.unwrap().recovery.is_some() && tried > 10);
    Vault::unlock(&root, b"new pw").unwrap();

    // A vault object from before a password change must not undo it.
    let mut stale = Vault::unlock(&root, b"new pw").unwrap();
    drop(s.vault);
    let mut fresh = Vault::unlock(&root, b"new pw").unwrap();
    fresh.change_password(b"newest pw").unwrap();
    drop(fresh);
    let refused = stale.replace_keys(b"x", &mut |_| true);
    assert!(matches!(refused, Err(Error::InUse)));
    Vault::unlock(&root, b"newest pw").unwrap();
}

#[test]
fn a_change_meanwhile_is_not_lost() {
    let mut s = setup();
    // The same file with other contents, as from another PC.
    let elsewhere = s.tmp.path().join("elsewhere");
    copy_dir(&s.root(), &elsewhere);
    let other = Vault::unlock(&elsewhere, b"old pw").unwrap();
    put(&other, "/Docs/big.bin", 1234);
    drop(other);
    let old = on_disk(&s.root());
    let (path, data) = on_disk(&elsewhere)
        .into_iter()
        .find(|(path, data)| path.starts_with("d") && old[path] != *data)
        .unwrap();
    let target = s.root().join(path);
    let mut changed = false;
    let result = s.vault.replace_keys(b"new pw", &mut |p| {
        // Late enough that the file has been encrypted already.
        if !changed && p.done > p.total * 9 / 10 {
            fs::write(&target, &data).unwrap();
            changed = true;
        }
        true
    });
    assert!(changed && matches!(result, Err(Error::NotAllowed(_))));
    drop(s.vault);
    let vault = Vault::unlock(&s.tmp.path().join("vault"), b"old pw").unwrap();
    assert_eq!(vault.stat("/Docs/big.bin").unwrap().size, Some(1234));
    assert_eq!(problems(&vault), [""; 0]);
}

#[test]
fn a_manipulated_rekey_json_deletes_nothing_in_use() {
    let s = setup();
    let (root, before) = (s.root(), listing(&s.vault, ""));
    drop(s.vault);
    let precious = s.tmp.path().join("precious");
    fs::create_dir(&precious).unwrap();
    fs::write(precious.join("x"), b"x").unwrap();
    let live = storages(&root);
    let names = |names: &[String]| serde_json::to_string(names).unwrap();
    let outside = ["../../precious".to_string(), "..\\..\\..\\precious".into()];
    let mut cases = vec![
        (names(&live), names(&live)),
        (names(&outside), names(&live)),
        (names(&live), names(&outside)),
        ("3".into(), "{}".into()),
    ];
    // Folders in use, passed off as leftovers.
    for name in &live {
        cases.push((names(&live), names(std::slice::from_ref(name))));
    }
    for (old, new) in cases {
        let text = format!(r#"{{"earlier_roots":[],"pending":{{"old":{old},"new":{new}}}}}"#);
        fs::write(root.join("rekey.json"), text).unwrap();
        let mut vault = Vault::unlock(&root, b"old pw").unwrap();
        assert_eq!(listing(&vault, ""), before);
        let stopped = vault.replace_keys(b"x", &mut |_| false).unwrap();
        assert!(stopped.cancelled);
        assert_eq!(listing(&vault, ""), before);
        assert!(precious.join("x").exists());
    }
}

#[test]
fn backups_follow_a_new_recovery_key() {
    let mut s = setup();
    let dest = s.tmp.path().join("backup");
    s.vault.back_up(&dest, &mut |_| true).unwrap();
    let new = s.vault.replace_recovery_key().unwrap();
    let report = s.vault.back_up(&dest, &mut |_| true).unwrap();
    assert_eq!((report.copied, report.removed), (0, 0));
    Vault::unlock_with_recovery_key(&dest, &new).unwrap();
    assert!(Vault::unlock_with_recovery_key(&dest, &s.recovery).is_err());
}

#[test]
fn backups_follow_new_keys() {
    let mut s = setup();
    // More files than may vanish from a backup unnoticed.
    for i in 0..30 {
        put(&s.vault, &format!("/Empty/{i}"), i);
    }
    let before = listing(&s.vault, "");
    let dest = s.tmp.path().join("backup");
    s.vault.back_up(&dest, &mut |_| true).unwrap();
    let old_backup = s.tmp.path().join("old backup");
    copy_dir(&dest, &old_backup);
    // Twice, as if this backup had missed the first time.
    s.replace();
    s.vault.replace_keys(b"new pw", &mut |_| true).unwrap();

    // Interrupted anywhere, the backup opens with one of the passwords.
    let mut stop_after = 0;
    loop {
        let mut calls = 0;
        let report = s
            .vault
            .back_up(&dest, &mut |_| {
                calls += 1;
                calls <= stop_after
            })
            .unwrap();
        if !report.check.cancelled {
            assert_eq!(report.kept, 0);
            assert!(report.removed > 30 && !report.kept_old_keys);
            break;
        }
        let backup = Vault::unlock(&dest, b"old pw").unwrap();
        assert_eq!(listing(&backup, ""), before);
        stop_after += 7;
    }
    let mut backup = Vault::unlock(&dest, b"new pw").unwrap();
    assert_eq!(listing(&backup, ""), before);
    assert_eq!(problems(&backup), [""; 0]);
    assert_eq!(storages(&dest), storages(&s.root()));
    assert!(Vault::unlock(&dest, b"old pw").is_err());
    let again = s.vault.back_up(&dest, &mut |_| true).unwrap();
    assert_eq!((again.copied, again.removed), (0, 0));

    // A vault restored from the backup still knows the older backup.
    let restored = s.tmp.path().join("restored");
    copy_dir(&dest, &restored);
    backup = Vault::unlock(&restored, b"new pw").unwrap();
    backup.back_up(&old_backup, &mut |_| true).unwrap();
    let old_backup = Vault::unlock(&old_backup, b"new pw").unwrap();
    assert_eq!(listing(&old_backup, ""), before);
}

#[test]
fn an_old_backup_stays_complete_while_the_vault_has_problems() {
    let mut s = setup();
    let before = listing(&s.vault, "");
    let dest = s.tmp.path().join("backup");
    s.vault.back_up(&dest, &mut |_| true).unwrap();
    s.replace();
    let (path, _) = on_disk(&s.root())
        .into_iter()
        .max_by_key(|(_, data)| data.len())
        .unwrap();
    fs::write(s.root().join(path), b"damaged").unwrap();
    let report = s.vault.back_up(&dest, &mut |_| true).unwrap();
    assert!(report.kept_old_keys);
    let backup = Vault::unlock(&dest, b"old pw").unwrap();
    assert_eq!(listing(&backup, ""), before);
    // Once the damaged file is gone, the backup moves to the new keys.
    s.vault.remove("/Docs/big.bin").unwrap();
    s.vault.back_up(&dest, &mut |_| true).unwrap();
    let backup = Vault::unlock(&dest, b"new pw").unwrap();
    assert_eq!(listing(&backup, ""), listing(&s.vault, ""));
}

#[test]
fn another_vaults_backup_is_still_refused() {
    let mut s = setup();
    let (other, _) = Vault::create(&s.tmp.path().join("other"), b"pw", TEST_KDF).unwrap();
    let dest = s.tmp.path().join("backup");
    other.back_up(&dest, &mut |_| true).unwrap();
    s.replace();
    let refused = s.vault.back_up(&dest, &mut |_| true);
    assert!(matches!(refused, Err(Error::NotAllowed(_))));
}

#[test]
fn testing_the_recovery_key_changes_nothing() {
    let mut s = setup();
    let root = s.root();
    let before = on_disk(&root);
    Vault::check_recovery_key(&root, &s.recovery).unwrap();
    let (other, other_key) = Vault::create(&s.tmp.path().join("other"), b"pw", TEST_KDF).unwrap();
    drop(other);
    assert!(matches!(
        Vault::check_recovery_key(&root, &other_key),
        Err(Error::WrongRecoveryKey)
    ));
    assert_eq!(on_disk(&root), before);

    // A damaged vault.json: the spare copy answers, and nothing is repaired.
    let config = fs::read(root.join("vault.json")).unwrap();
    fs::write(root.join("vault.json"), b"damaged").unwrap();
    Vault::check_recovery_key(&root, &s.recovery).unwrap();
    assert_eq!(fs::read(root.join("vault.json")).unwrap(), b"damaged");
    fs::write(root.join("vault.json"), config).unwrap();

    // Replaced keys: only the newest works.
    let new = s.vault.replace_recovery_key().unwrap();
    assert!(Vault::check_recovery_key(&root, &s.recovery).is_err());
    Vault::check_recovery_key(&root, &new).unwrap();
    let newest = s.replace().recovery.unwrap();
    assert!(Vault::check_recovery_key(&root, &new).is_err());
    Vault::check_recovery_key(&root, &newest).unwrap();
}
