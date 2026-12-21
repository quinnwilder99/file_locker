//! End to end: `flk create`, `flk mount`, write through the drive, Ctrl+Break
//! to lock, then check the vault. Skipped if WinFsp is not installed.

use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use std::{fs, thread};

use windows_sys::Win32::System::Console::{GenerateConsoleCtrlEvent, CTRL_BREAK_EVENT};

const FLK: &str = env!("CARGO_BIN_EXE_flk");
const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
const PASSWORD: &str = "correct horse battery";

fn flk(args: &[&str], stdin: &str) -> std::process::Output {
    let mut child = Command::new(FLK)
        .arg("--password-stdin")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// Starts `flk mount` and waits until the drive is there. Returns the process
/// and its output lines, or `None` to skip the test without WinFsp.
fn mount(vault: &str, drive: &str) -> Option<(Child, mpsc::Receiver<String>)> {
    let mut child = Command::new(FLK)
        // Typed sloppily on purpose ("t" for "T:"); flk normalizes it.
        .args([
            "--password-stdin",
            "mount",
            vault,
            "--drive",
            &drive.trim_end_matches(':').to_lowercase(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .unwrap();

    // Wait for the "Unlocked at" line (or the process to fail).
    let (tx, rx) = mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let _ = tx.send(line.unwrap());
        }
    });
    let first = rx.recv_timeout(Duration::from_secs(30));
    let Ok(first) = first else {
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("WinFsp is not installed") {
            eprintln!("skipping: WinFsp is not installed");
            return None;
        }
        panic!("flk mount did not start: {err}");
    };
    assert!(
        first.starts_with(&format!("Unlocked at {drive}")),
        "{first}"
    );
    Some((child, rx))
}

#[test]
fn mount_write_and_lock_with_ctrl_break() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = tmp.path().join("vault");
    let vault = vault.to_str().unwrap();
    let created = flk(&["create", vault], &format!("{PASSWORD}\n"));
    assert!(created.status.success(), "{created:?}");

    let Some(drive) = free_letter(0) else {
        eprintln!("skipping: no free drive letter");
        return;
    };
    let Some((mut child, rx)) = mount(vault, &drive) else {
        return;
    };

    let root = format!("{drive}\\");
    fs::write(format!("{root}note.txt"), b"written through the drive").unwrap();

    // Replacing the keys now would pull the files out from under the drive.
    let input = format!("{PASSWORD}\nanother password\n");
    let refused = flk(&["replace-keys", vault], &input);
    assert!(!refused.status.success());
    let why = String::from_utf8_lossy(&refused.stderr);
    assert!(why.contains("in use"), "{why}");
    assert!(fs::read(format!("{root}note.txt")).is_ok());

    // SAFETY: plain Win32 call; the child is in its own process group.
    let sent = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) };
    assert_ne!(sent, 0, "GenerateConsoleCtrlEvent failed");
    let locked = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    assert_eq!(locked, "Locked.");
    assert!(child.wait().unwrap().success());
    assert!(!std::path::Path::new(&root).exists(), "drive removed");

    let out = tmp.path().join("out");
    let exported = flk(
        &["export", vault, out.to_str().unwrap()],
        &format!("{PASSWORD}\n"),
    );
    assert!(exported.status.success(), "{exported:?}");
    assert_eq!(
        fs::read(out.join("note.txt")).unwrap(),
        b"written through the drive"
    );
}

/// Kills the process that serves the drive while a program is changing a file,
/// as a crash would. What was saved before must survive, every time.
#[test]
fn killed_while_writing() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = tmp.path().join("vault");
    let vault = vault.to_str().unwrap();
    let created = flk(&["create", vault], &format!("{PASSWORD}\n"));
    assert!(created.status.success(), "{created:?}");
    // Another letter than the test above, which runs at the same time.
    let Some(drive) = free_letter(1) else {
        eprintln!("skipping: no free drive letter");
        return;
    };
    let file = format!("{drive}\\important.bin");
    let saved = 300_000;

    for round in 0..4u64 {
        let Some((mut child, _rx)) = mount(vault, &drive) else {
            return;
        };
        if round > 0 {
            // Bytes are never zero, so a zero would be lost data.
            let found = fs::read(&file).expect("the file survived the crash");
            assert!(found.len() >= saved, "round {round}: {} bytes", found.len());
            assert!(found.iter().all(|&b| b != 0), "round {round}");
            assert_eq!(fs::metadata(&file).unwrap().len(), found.len() as u64);
        }
        fs::write(&file, vec![1u8; saved]).unwrap();

        let path = file.clone();
        let writer = thread::spawn(move || {
            use std::os::windows::fs::FileExt;
            let file = fs::OpenOptions::new().write(true).open(path).unwrap();
            let mut len = saved as u64;
            let mut writes = 0u64;
            loop {
                let block = vec![(writes % 250 + 2) as u8; 50_000];
                // Every third write appends; the others overwrite.
                let offset = match writes % 3 {
                    0 => len,
                    _ => writes * 7_919 * 1_000 % (len - 50_000),
                };
                if file.seek_write(&block, offset).ok() != Some(block.len()) {
                    return writes;
                }
                len = len.max(offset + 50_000);
                writes += 1;
            }
        });
        thread::sleep(Duration::from_millis(150 + round * 87));
        child.kill().unwrap();
        child.wait().unwrap();
        let writes = writer.join().unwrap();
        assert!(writes > 0, "the file was being written to");
        let gone = format!("{drive}\\");
        for _ in 0..100 {
            if !std::path::Path::new(&gone).exists() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The highest free drive letter, like `flk mount` would pick, after skipping
/// some.
fn free_letter(skip: usize) -> Option<String> {
    (b'D'..=b'Z')
        .rev()
        .map(|l| format!("{}:", l as char))
        .filter(|d| !std::path::Path::new(&format!("{d}\\")).exists())
        .nth(skip)
}
