//! The power test, cut short by killing processes instead of the power: the
//! drive's process (as when the drive goes away), or the writer. Real power
//! cuts and pulled drives are done by hand: see docs/POWER-TESTS.md.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use vault_core::{KdfParams, Vault};

const PASSWORD: &str = "power test password";
const KDF: KdfParams = KdfParams {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

fn tool() -> Command {
    Command::new(env!("CARGO_BIN_EXE_flk-power-test"))
}

/// Mounts the vault in a process of its own. `None` without WinFsp.
fn mount(vault: &Path) -> Option<(Child, String)> {
    let mut child = tool()
        .arg("mount")
        .arg(vault)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{PASSWORD}").unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    match line.trim().strip_prefix("Mounted at ") {
        Some(drive) => Some((child, drive.to_string())),
        None => {
            let out = child.wait_with_output().unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains("WinFsp"), "mount failed: {err}");
            eprintln!("skipping: WinFsp is not installed");
            None
        }
    }
}

fn start_run(target: &str, logs: &Path, seconds: Option<u64>) -> Child {
    let mut cmd = tool();
    cmd.args(["run", target, "--quiet", "--log"]).arg(logs);
    if let Some(s) = seconds {
        cmd.args(["--seconds", &s.to_string()]);
    }
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn wait(child: Child, limit: Duration) -> Output {
    let started = Instant::now();
    let mut child = child;
    while child.try_wait().unwrap().is_none() {
        assert!(started.elapsed() < limit, "a process did not end");
        std::thread::sleep(Duration::from_millis(100));
    }
    child.wait_with_output().unwrap()
}

fn verify(args: &[&str], logs: &Path) -> (bool, String) {
    let mut child = tool()
        .arg("verify")
        .args(args)
        .arg("--log")
        .arg(logs)
        .arg("--password-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{PASSWORD}").unwrap();
    let out = wait(child, Duration::from_secs(120));
    let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    (out.status.success(), text)
}

fn confirmed(text: &str) -> usize {
    text.split(" confirmed changes")
        .next()
        .and_then(|t| t.rsplit(' ').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

#[test]
fn cut_short_in_every_way_and_checked() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    drop(Vault::create(&vault_dir, PASSWORD.as_bytes(), KDF).unwrap());
    let logs: PathBuf = tmp.path().join("logs");
    let vault_arg = vault_dir.to_str().unwrap().to_string();

    for (cycle, how) in ["drive gone", "writer killed", "writer done"]
        .iter()
        .enumerate()
    {
        let Some((mut mounted, drive)) = mount(&vault_dir) else {
            return;
        };
        let target = format!("{drive}\\");
        let seconds = (*how == "writer done").then_some(3);
        let mut run = start_run(&target, &logs, seconds);
        std::thread::sleep(Duration::from_millis(2500 + 700 * cycle as u64));
        match *how {
            "drive gone" => {
                mounted.kill().unwrap();
                let out = wait(run, Duration::from_secs(60));
                assert!(
                    !out.status.success(),
                    "the writer went on without its drive"
                );
            }
            "writer killed" => {
                run.kill().unwrap();
                wait(run, Duration::from_secs(30));
                mounted.kill().unwrap();
            }
            _ => {
                let out = wait(run, Duration::from_secs(60));
                assert!(
                    out.status.success(),
                    "{}",
                    String::from_utf8_lossy(&out.stderr)
                );
                mounted.kill().unwrap();
            }
        }
        let _ = mounted.wait();
        // WinFsp removes the drive when its process ends.
        let gone = Instant::now();
        while Path::new(&target).exists() && gone.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(100));
        }

        let (ok, text) = verify(&["--vault", &vault_arg], &logs);
        assert!(ok && text.contains("PASSED"), "{how}:\n{text}");
        assert!(
            confirmed(&text) >= 5,
            "{how}: too few changes to mean anything:\n{text}"
        );
        eprintln!("{how}:\n{text}");
    }
}

/// The checker must notice a confirmed change that was lost.
#[test]
fn a_lost_change_is_noticed() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    drop(Vault::create(&vault_dir, PASSWORD.as_bytes(), KDF).unwrap());
    let logs = tmp.path().join("logs");
    let Some((mut mounted, drive)) = mount(&vault_dir) else {
        return;
    };
    let out = wait(
        start_run(&format!("{drive}\\"), &logs, Some(2)),
        Duration::from_secs(60),
    );
    assert!(out.status.success());
    mounted.kill().unwrap();
    let _ = mounted.wait();
    std::thread::sleep(Duration::from_secs(1));

    // Change one byte of a file that the log says was confirmed.
    let vault = Vault::unlock(&vault_dir, PASSWORD.as_bytes()).unwrap();
    let run = vault.list("/power-test").unwrap().remove(0).name;
    let file = vault
        .list(&format!("/power-test/{run}"))
        .unwrap()
        .into_iter()
        .find(|e| e.name.starts_with('e') && e.size.unwrap_or(0) > 0)
        .expect("an edited file");
    let mut f = vault
        .open_file(&format!("/power-test/{run}/{}", file.name))
        .unwrap();
    let mut byte = [0u8];
    f.read_at(0, &mut byte).unwrap();
    f.write_at(0, &[byte[0] ^ 1]).unwrap();
    f.sync().unwrap();
    drop((f, vault));

    let (ok, text) = verify(&["--vault", vault_dir.to_str().unwrap()], &logs);
    assert!(
        !ok && text.contains("BROKEN") && text.contains(&file.name),
        "{text}"
    );
    assert!(logs
        .read_dir()
        .unwrap()
        .any(|e| e.unwrap().path().extension().unwrap() == "failed"));
}

/// The same test on a plain folder, for comparison with what Windows does.
#[test]
fn a_plain_folder_passes_too() {
    let tmp = tempfile::tempdir().unwrap();
    let logs = tmp.path().join("logs");
    let target = tmp.path().join("plain");
    std::fs::create_dir(&target).unwrap();
    let out = wait(
        start_run(target.to_str().unwrap(), &logs, Some(2)),
        Duration::from_secs(60),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The log holds the folder relative to its drive's root.
    let root = format!("{}\\", &tmp.path().to_str().unwrap()[..2]);
    let (ok, text) = verify(&["--plain", &root], &logs);
    assert!(ok && text.contains("PASSED"), "{text}");
}

/// Many more drives gone at random moments:
/// `cargo test --release -p power-test -- --ignored soak`.
#[test]
#[ignore = "long: about 3 minutes"]
fn soak_drive_gone() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    drop(Vault::create(&vault_dir, PASSWORD.as_bytes(), KDF).unwrap());
    let logs = tmp.path().join("logs");
    let vault_arg = vault_dir.to_str().unwrap().to_string();
    let mut total = 0;
    for cycle in 0..25u64 {
        let Some((mut mounted, drive)) = mount(&vault_dir) else {
            return;
        };
        let run = start_run(&format!("{drive}\\"), &logs, None);
        // A different moment each time, from 0.3 to 5 seconds in.
        std::thread::sleep(Duration::from_millis(300 + (cycle * 7919) % 4700));
        mounted.kill().unwrap();
        let _ = mounted.wait();
        wait(run, Duration::from_secs(60));
        let gone = Instant::now();
        while Path::new(&format!("{drive}\\")).exists() && gone.elapsed() < Duration::from_secs(10)
        {
            std::thread::sleep(Duration::from_millis(100));
        }
        let (ok, text) = verify(&["--vault", &vault_arg], &logs);
        assert!(ok, "cycle {cycle}:\n{text}");
        total += confirmed(&text);
    }
    eprintln!("25 cycles, {total} confirmed changes, all kept");
}
