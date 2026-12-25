//! Mounts a real vault through WinFsp and drives it with ordinary file APIs.
//! Skipped (with a message) when WinFsp is not installed.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use vault_core::{KdfParams, Vault};

const TEST_KDF: KdfParams = KdfParams {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};
const MARKER: &[u8] = b"plaintext marker 7f3a9c that must never reach the disk";

fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for item in fs::read_dir(root).unwrap() {
        let path = item.unwrap().path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else {
            out.push(path);
        }
    }
    out
}

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn mounted_drive_behaves_like_a_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let (vault, _) = Vault::create(&vault_dir, b"pw", TEST_KDF).unwrap();
    let mounted = match flk_mount::mount_on_free_letter(vault, None) {
        Ok(m) => m,
        Err(flk_mount::MountError::WinFspMissing) => {
            eprintln!("skipping: WinFsp is not installed");
            return;
        }
        Err(e) => panic!("{e}"),
    };
    let letter = mounted.mount_point().to_string();
    let root = PathBuf::from(format!("{letter}\\"));
    let big = pseudo_random(3 * 1024 * 1024 + 4321, 42);

    // Create, write, read.
    fs::create_dir_all(root.join("Docs").join("Sub")).unwrap();
    fs::write(root.join("Docs").join("hello.txt"), MARKER).unwrap();
    assert_eq!(
        fs::read(root.join("Docs").join("hello.txt")).unwrap(),
        MARKER
    );
    fs::write(root.join("Docs").join("big.bin"), &big).unwrap();
    assert_eq!(fs::read(root.join("Docs").join("big.bin")).unwrap(), big);
    assert_eq!(
        fs::metadata(root.join("Docs").join("big.bin"))
            .unwrap()
            .len(),
        big.len() as u64
    );

    // Case-insensitive, case-preserving.
    assert_eq!(
        fs::read(root.join("DOCS").join("HELLO.TXT")).unwrap(),
        MARKER
    );
    assert_eq!(names(&root), ["Docs"]);
    assert!(matches!(
        fs::create_dir(root.join("docs")).map_err(|e| e.kind()),
        Err(ErrorKind::AlreadyExists)
    ));

    // Append, overwrite in the middle, truncate, extend.
    let path = root.join("Docs").join("edit.txt");
    fs::write(&path, b"0123456789").unwrap();
    OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"abc")
        .unwrap();
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        f.seek(SeekFrom::Start(2)).unwrap();
        f.write_all(b"XY").unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        let mut back = String::new();
        f.read_to_string(&mut back).unwrap();
        assert_eq!(back, "01XY456789abc");
        f.set_len(4).unwrap();
        f.set_len(6).unwrap();
    }
    assert_eq!(fs::read(&path).unwrap(), b"01XY\0\0");

    // Several handles to one file agree on its contents and length.
    {
        let mut a = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut b = OpenOptions::new().read(true).open(&path).unwrap();
        a.seek(SeekFrom::End(0)).unwrap();
        a.write_all(b"tail").unwrap();
        let mut seen = Vec::new();
        b.read_to_end(&mut seen).unwrap();
        assert_eq!(seen, b"01XY\0\0tail");
    }

    // Renames: file, folder (contents follow), case-only, and replace.
    fs::rename(&path, root.join("Docs").join("edited.txt")).unwrap();
    fs::rename(root.join("Docs").join("Sub"), root.join("Moved")).unwrap();
    fs::write(root.join("Moved").join("inner.txt"), b"inner").unwrap();
    fs::rename(root.join("Moved"), root.join("Docs").join("Moved")).unwrap();
    assert_eq!(
        fs::read(root.join("Docs").join("Moved").join("inner.txt")).unwrap(),
        b"inner"
    );
    fs::rename(
        root.join("Docs").join("edited.txt"),
        root.join("Docs").join("EDITED.txt"),
    )
    .unwrap();
    fs::write(root.join("Docs").join("old.txt"), b"old").unwrap();
    fs::rename(
        root.join("Docs").join("EDITED.txt"),
        root.join("Docs").join("old.txt"),
    )
    .unwrap();
    assert_eq!(
        fs::read(root.join("Docs").join("old.txt")).unwrap(),
        b"01XY\0\0tail"
    );
    assert_eq!(
        names(&root.join("Docs")),
        ["Moved", "big.bin", "hello.txt", "old.txt"]
    );

    // Timestamps can be set and read back.
    let when = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    OpenOptions::new()
        .write(true)
        .open(root.join("Docs").join("hello.txt"))
        .unwrap()
        .set_modified(when)
        .unwrap();
    assert_eq!(
        fs::metadata(root.join("Docs").join("hello.txt"))
            .unwrap()
            .modified()
            .unwrap(),
        when
    );

    // Deletes; a non-empty folder cannot be removed.
    assert!(fs::remove_dir(root.join("Docs").join("Moved")).is_err());
    fs::remove_file(root.join("Docs").join("Moved").join("inner.txt")).unwrap();
    fs::remove_dir(root.join("Docs").join("Moved")).unwrap();
    fs::remove_file(root.join("Docs").join("old.txt")).unwrap();
    // The name is free again straight away.
    fs::write(root.join("Docs").join("old.txt"), b"again").unwrap();
    assert_eq!(
        names(&root.join("Docs")),
        ["big.bin", "hello.txt", "old.txt"]
    );

    // Nothing readable reached the vault folder.
    for file in files_under(&vault_dir) {
        let bytes = fs::read(&file).unwrap();
        assert!(
            !bytes.windows(MARKER.len()).any(|w| w == MARKER),
            "{} holds plaintext",
            file.display()
        );
        let name = file.to_string_lossy().to_lowercase();
        assert!(!name.contains("hello") && !name.contains("docs"), "{name}");
    }

    // Unmount, then check the vault directly.
    mounted.unmount();
    assert!(!root.exists(), "drive is gone after unmounting");
    let vault = Vault::unlock(&vault_dir, b"pw").unwrap();
    let out = tmp.path().join("out");
    vault.export("/", &out).unwrap();
    assert_eq!(fs::read(out.join("Docs").join("big.bin")).unwrap(), big);
    assert_eq!(
        fs::read(out.join("Docs").join("hello.txt")).unwrap(),
        MARKER
    );
    assert_eq!(
        fs::read(out.join("Docs").join("old.txt")).unwrap(),
        b"again"
    );
}

#[test]
fn a_backup_mounts_read_only() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, dest) = (tmp.path().join("vault"), tmp.path().join("backup"));
    let (vault, _) = Vault::create(&root, b"pw", TEST_KDF).unwrap();
    vault.create_dir("/Docs").unwrap();
    let mut file = vault.create_file("/Docs/a.txt").unwrap();
    file.write_at(0, b"kept").unwrap();
    file.sync().unwrap();
    drop(file);
    vault.back_up(&dest, &mut |_| true).unwrap();
    let before: Vec<(PathBuf, Vec<u8>)> = files_under(&dest)
        .into_iter()
        .map(|p| (p.clone(), fs::read(&p).unwrap()))
        .collect();

    let backup = Vault::open_backup(&dest, b"pw").unwrap();
    let mounted = match flk_mount::mount_on_free_letter(backup, None) {
        Ok(m) => m,
        Err(flk_mount::MountError::WinFspMissing) => {
            eprintln!("skipping: WinFsp is not installed");
            return;
        }
        Err(e) => panic!("{e:?}"),
    };
    let letter = mounted.mount_point().to_string();
    let drive = PathBuf::from(format!("{letter}\\"));
    let a = drive.join("Docs").join("a.txt");
    assert_eq!(fs::read(&a).unwrap(), b"kept");
    assert_eq!(names(&drive.join("Docs")), ["a.txt"]);
    let refused = |r: std::io::Result<()>| {
        let e = r.expect_err("must be refused");
        // ERROR_WRITE_PROTECT
        assert_eq!(e.raw_os_error(), Some(19), "{e:?}");
    };
    refused(fs::write(&a, b"changed"));
    refused(fs::write(drive.join("new.txt"), b"new"));
    refused(fs::create_dir(drive.join("New")));
    refused(fs::remove_file(&a));
    refused(fs::rename(&a, drive.join("Docs").join("b.txt")));
    refused(OpenOptions::new().append(true).open(&a).map(|_| ()));
    // Reading works with any program, including one that copies the folder.
    let copy = tmp.path().join("copy");
    let robocopy = std::process::Command::new("robocopy")
        .arg(&drive)
        .arg(&copy)
        .args(["/E", "/NJH", "/NJS", "/NP"])
        .output()
        .unwrap();
    assert!(
        robocopy.status.code().is_some_and(|c| c < 8),
        "{robocopy:?}"
    );
    assert_eq!(fs::read(copy.join("Docs").join("a.txt")).unwrap(), b"kept");
    mounted.unmount();

    let after: Vec<(PathBuf, Vec<u8>)> = files_under(&dest)
        .into_iter()
        .map(|p| (p.clone(), fs::read(&p).unwrap()))
        .collect();
    assert!(before == after, "the backup changed");
}

/// A drive letter can be taken between looking and mounting, as when two
/// vaults are unlocked at the same moment: the next free one is used.
#[test]
fn a_taken_drive_letter_is_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let make = |name: &str, text: &[u8]| {
        let (vault, _) = Vault::create(&tmp.path().join(name), b"pw", TEST_KDF).unwrap();
        let mut file = vault.create_file("/which.txt").unwrap();
        file.write_at(0, text).unwrap();
        file.sync().unwrap();
        drop(file);
        vault
    };
    let first = match flk_mount::mount_on_free_letter(make("a", b"first"), None) {
        Ok(m) => m,
        Err(flk_mount::MountError::WinFspMissing) => {
            eprintln!("skipping: WinFsp is not installed");
            return;
        }
        Err(e) => panic!("{e}"),
    };
    let taken = first.mount_point().to_string();
    // Told to use the taken letter first, as after a race. (Other tests may
    // take letters meanwhile, so more than one free letter follows.)
    let free = flk_mount::free_drive_letters();
    let letters: Vec<&str> = [taken.as_str()]
        .into_iter()
        .chain(free.iter().map(String::as_str))
        .collect();
    let second = flk_mount::mount_first(make("b", b"second"), &letters).unwrap();
    assert_ne!(second.mount_point(), taken);
    // A remembered letter that is in use now is passed over.
    let third = flk_mount::mount_on_free_letter(make("c", b"third"), Some(&taken)).unwrap();
    assert!(third.mount_point() != taken && third.mount_point() != second.mount_point());

    for (mounted, text) in [(&first, "first"), (&second, "second"), (&third, "third")] {
        let path = format!("{}\\which.txt", mounted.mount_point());
        assert_eq!(fs::read_to_string(path).unwrap(), text);
    }
    assert!(flk_mount::mount_first(make("d", b"fourth"), &[&taken]).is_err());
}

/// Ten vaults unlocked at the same moment each get a drive of their own.
/// Each used to draw up its list of free letters at the same instant, so
/// the lists were the same and the sixth found all five it tries taken.
#[test]
fn vaults_mounted_at_once_each_get_their_own_drive() {
    let tmp = tempfile::tempdir().unwrap();
    for round in 0..3 {
        let vaults: Vec<Vault> = (0..10)
            .map(|i| {
                let root = tmp.path().join(format!("{round}-{i}"));
                let (vault, _) = Vault::create(&root, b"pw", TEST_KDF).unwrap();
                let mut file = vault.create_file("/which.txt").unwrap();
                file.write_at(0, i.to_string().as_bytes()).unwrap();
                file.sync().unwrap();
                drop(file);
                vault
            })
            .collect();
        let start = std::sync::Arc::new(std::sync::Barrier::new(vaults.len()));
        let threads: Vec<_> = vaults
            .into_iter()
            .map(|vault| {
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    flk_mount::mount_on_free_letter(vault, None)
                })
            })
            .collect();
        let mut mounted = Vec::new();
        for (i, thread) in threads.into_iter().enumerate() {
            let m = match thread.join().unwrap() {
                Ok(m) => m,
                Err(flk_mount::MountError::WinFspMissing) => return,
                Err(e) => panic!("round {round}, vault {i}: {e}"),
            };
            let shown = fs::read_to_string(format!("{}\\which.txt", m.mount_point())).unwrap();
            assert_eq!(
                shown,
                i.to_string(),
                "round {round}: {} shows another vault",
                m.mount_point()
            );
            mounted.push(m);
        }
    }
}
