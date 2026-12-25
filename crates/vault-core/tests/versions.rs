//! Earlier versions in backups, and opening backups read-only.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use vault_core::{Error, KdfParams, Vault};

const KDF: KdfParams = KdfParams {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};
const PASSWORD: &[u8] = b"password";

fn write(vault: &Vault, path: &str, data: &[u8]) {
    let mut file = match vault.open_file(path) {
        Err(Error::NotFound(_)) => vault.create_file(path).unwrap(),
        file => file.unwrap(),
    };
    file.set_len(0).unwrap();
    file.write_at(0, data).unwrap();
    file.sync().unwrap();
}

/// Every file in a vault, by path.
fn contents(vault: &Vault) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut folders = vec![String::new()];
    while let Some(dir) = folders.pop() {
        for entry in vault.list(if dir.is_empty() { "/" } else { &dir }).unwrap() {
            let path = format!("{dir}/{}", entry.name);
            if entry.size.is_none() {
                folders.push(path);
            } else {
                let mut file = vault.open_file(&path).unwrap();
                let mut data = vec![0; file.len() as usize];
                file.read_at(0, &mut data).unwrap();
                out.insert(path, data);
            }
        }
    }
    out
}

fn files(list: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
    list.iter()
        .map(|(p, d)| (p.to_string(), d.as_bytes().to_vec()))
        .collect()
}

/// Every file on disk under `root`, with its bytes.
fn disk(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for item in fs::read_dir(&folder).unwrap() {
            let path = item.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else {
                out.insert(path.clone(), fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn back_up(vault: &Vault, dest: &Path) -> vault_core::BackupReport {
    let report = vault.back_up(dest, &mut |_| true).unwrap();
    assert!(report.check.problems.is_empty(), "{:?}", report.check);
    report
}

fn newest_version(dest: &Path) -> Vault {
    let versions = Vault::backup_versions(dest);
    Vault::open_backup(&versions[0].path, PASSWORD).unwrap()
}

#[test]
fn what_a_backup_replaces_or_removes_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, dest) = (tmp.path().join("v"), tmp.path().join("b"));
    let (vault, _) = Vault::create(&root, PASSWORD, KDF).unwrap();
    let long = "a long name ".repeat(16);
    vault.create_dir("/Docs").unwrap();
    vault.create_dir("/Docs/Deep").unwrap();
    vault.create_dir("/Old").unwrap();
    for (path, data) in [
        ("/Docs/report", "first draft"),
        ("/Docs/Deep/notes", "notes"),
        ("/Docs/same", "same"),
        ("/Old/letter", "letter"),
        ("/top", "top"),
    ] {
        write(&vault, path, data.as_bytes());
    }
    write(&vault, &format!("/Docs/{long}"), b"long");
    let report = back_up(&vault, &dest);
    assert_eq!(report.versioned, 0);
    assert!(Vault::backup_versions(&dest).is_empty());

    // Unchanged: no version.
    assert_eq!(back_up(&vault, &dest).versioned, 0);
    assert!(Vault::backup_versions(&dest).is_empty());

    // Changed, deleted, renamed, and a folder deleted and made again.
    write(&vault, "/Docs/report", b"second draft");
    vault.remove("/Docs/Deep").unwrap();
    vault.remove(&format!("/Docs/{long}")).unwrap();
    vault.rename("/top", "/renamed").unwrap();
    vault.remove("/Old").unwrap();
    vault.create_dir("/Old").unwrap();
    write(&vault, "/Old/letter", b"new letter");
    let report = back_up(&vault, &dest);
    assert_eq!(report.versioned, 5);

    let versions = Vault::backup_versions(&dest);
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].files, 5);
    let version = newest_version(&dest);
    assert_eq!(
        contents(&version),
        files(&[
            ("/Docs/report", "first draft"),
            ("/Docs/Deep/notes", "notes"),
            (&format!("/Docs/{long}"), "long"),
            ("/Old/letter", "letter"),
            ("/top", "top"),
        ])
    );
    // The backup itself is the vault as it is now.
    let latest = Vault::open_backup(&dest, PASSWORD).unwrap();
    assert_eq!(contents(&latest), contents(&vault));

    // The next change makes a second version; the first stays.
    write(&vault, "/Docs/report", b"third draft");
    back_up(&vault, &dest);
    let versions = Vault::backup_versions(&dest);
    assert_eq!(versions.len(), 2);
    assert!(versions[0].made >= versions[1].made);
    assert_eq!(
        contents(&newest_version(&dest)),
        files(&[("/Docs/report", "second draft")])
    );
    // Check finds nothing wrong in a version.
    let check = version.check_contents(&mut |_| true).unwrap();
    assert!(check.problems.is_empty(), "{check:?}");
}

#[test]
fn a_backup_opened_read_only_cannot_change() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, dest) = (tmp.path().join("v"), tmp.path().join("b"));
    let (vault, _) = Vault::create(&root, PASSWORD, KDF).unwrap();
    vault.create_dir("/Docs").unwrap();
    write(&vault, "/Docs/a", b"a");
    back_up(&vault, &dest);
    write(&vault, "/Docs/a", b"b");
    back_up(&vault, &dest);
    let version = Vault::backup_versions(&dest)[0].path.clone();

    for folder in [&dest, &version] {
        let before = disk(&dest);
        let mut backup = Vault::open_backup(folder, PASSWORD).unwrap();
        assert!(backup.is_read_only());
        let read_only = |r: vault_core::Result<()>| assert!(matches!(r, Err(Error::ReadOnly)));
        read_only(backup.create_dir("/New"));
        read_only(backup.create_file("/new").map(|_| ()));
        read_only(backup.remove("/Docs/a").map(|_| ()));
        read_only(backup.rename("/Docs/a", "/Docs/c"));
        read_only(backup.import(&root.join("vault.json"), "/").map(|_| ()));
        read_only(backup.set_times("/Docs/a", None, None, None));
        read_only(backup.change_password(b"x"));
        read_only(backup.replace_recovery_key().map(|_| ()));
        read_only(backup.replace_keys(b"x", &mut |_| true).map(|_| ()));
        let mut file = backup.open_file("/Docs/a").unwrap();
        read_only(file.write_at(0, b"x"));
        read_only(file.set_len(0));
        file.sync().unwrap();
        drop(file);
        backup.check_contents(&mut |_| true).unwrap();
        backup
            .export(
                "/",
                &tmp.path().join(format!("out{}", folder.as_os_str().len())),
            )
            .unwrap();
        drop(backup);
        assert!(before == disk(&dest), "{}", folder.display());
    }
    assert!(matches!(
        Vault::open_backup(&dest, b"wrong"),
        Err(Error::WrongPassword)
    ));
}

#[test]
fn versions_open_with_the_present_password_and_expire() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, dest) = (tmp.path().join("v"), tmp.path().join("b"));
    let (mut vault, _) = Vault::create(&root, PASSWORD, KDF).unwrap();
    write(&vault, "/a", b"1");
    back_up(&vault, &dest);
    write(&vault, "/a", b"2");
    back_up(&vault, &dest);
    let version = Vault::backup_versions(&dest)[0].path.clone();

    // A new password, perhaps because the old one became known.
    vault.change_password(b"new").unwrap();
    write(&vault, "/a", b"3");
    back_up(&vault, &dest);
    assert!(Vault::open_backup(&version, PASSWORD).is_err());
    let old = Vault::open_backup(&version, b"new").unwrap();
    assert_eq!(contents(&old), files(&[("/a", "1")]));

    // Made 100 days ago: the next backup deletes it.
    let info = version.join("version.json");
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&info).unwrap()).unwrap();
    json["made"] = (json["made"].as_u64().unwrap() - 100 * 86_400).into();
    fs::write(&info, json.to_string()).unwrap();
    // One whose info was lost is still listed.
    let second = Vault::backup_versions(&dest)[0].path.clone();
    fs::remove_file(second.join("version.json")).unwrap();
    let report = back_up(&vault, &dest);
    assert_eq!(report.versions_removed, 1);
    let left: Vec<PathBuf> = Vault::backup_versions(&dest)
        .into_iter()
        .map(|v| v.path)
        .collect();
    assert_eq!(left, [second]);
}

#[test]
fn after_new_keys_the_backup_starts_afresh() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, dest) = (tmp.path().join("v"), tmp.path().join("b"));
    let (mut vault, _) = Vault::create(&root, PASSWORD, KDF).unwrap();
    write(&vault, "/a", b"1");
    back_up(&vault, &dest);
    write(&vault, "/a", b"2");
    back_up(&vault, &dest);
    assert_eq!(Vault::backup_versions(&dest).len(), 1);

    let report = vault.replace_keys(b"new", &mut |_| true).unwrap();
    assert!(report.recovery.is_some());
    let report = back_up(&vault, &dest);
    // The files under the old keys are not kept: whoever may know the old
    // password must not get them.
    assert_eq!(report.versioned, 0);
    assert_eq!(
        contents(&Vault::open_backup(&dest, b"new").unwrap()),
        files(&[("/a", "2")])
    );
    // Versions made before still need the old password, until they expire.
    let versions = Vault::backup_versions(&dest);
    assert_eq!(versions.len(), 1);
    assert!(Vault::open_backup(&versions[0].path, b"new").is_err());
    let old = Vault::open_backup(&versions[0].path, PASSWORD).unwrap();
    assert_eq!(contents(&old), files(&[("/a", "1")]));

    // Later changes make versions under the new keys.
    write(&vault, "/a", b"3");
    assert_eq!(back_up(&vault, &dest).versioned, 1);
    let newest = Vault::open_backup(&Vault::backup_versions(&dest)[0].path, b"new").unwrap();
    assert_eq!(contents(&newest), files(&[("/a", "2")]));
}

#[test]
fn many_files_gone_at_once_stay_in_the_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, dest) = (tmp.path().join("v"), tmp.path().join("b"));
    let (vault, _) = Vault::create(&root, PASSWORD, KDF).unwrap();
    for i in 0..30 {
        write(&vault, &format!("/f{i}"), b"x");
    }
    back_up(&vault, &dest);
    for i in 0..30 {
        vault.remove(&format!("/f{i}")).unwrap();
    }
    let report = back_up(&vault, &dest);
    assert_eq!((report.kept, report.versioned), (30, 0));
    assert!(Vault::backup_versions(&dest).is_empty());
}
