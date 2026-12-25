//! `flk check`, `backup`, `new-recovery-key` and `replace-keys`, end to end.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PASSWORD: &str = "correct horse battery";

/// Runs `flk` in `dir`; returns whether it succeeded and all it printed.
fn flk(dir: &Path, args: &[&str]) -> (bool, String) {
    flk_with(dir, args, &format!("{PASSWORD}\n{PASSWORD}\n"))
}

fn flk_with(dir: &Path, args: &[&str], input: &str) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_flk"))
        .current_dir(dir)
        .arg("--password-stdin")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

fn largest_stored_file(folder: &Path) -> PathBuf {
    let mut found = Vec::new();
    let mut folders = vec![folder.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                folders.push(entry.path());
            } else {
                found.push((meta.len(), entry.path()));
            }
        }
    }
    found.into_iter().max().unwrap().1
}

/// The recovery key in what `flk` printed.
fn recovery_key(text: &str) -> String {
    let line = text.lines().find(|l| l.matches('-').count() == 13);
    line.unwrap().trim().to_string()
}

#[test]
fn replacing_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("a.txt"), "hello").unwrap();
    let first = recovery_key(&flk(dir, &["create", "v"]).1);
    assert!(flk(dir, &["import", "v", "a.txt"]).0);
    let recover = |key: &str| flk_with(dir, &["recover", "v"], &format!("{key}\n{PASSWORD}\n")).0;
    let test = |key: &str| flk_with(dir, &["test-recovery-key", "v"], &format!("{key}\n"));

    let config = fs::read(dir.join("v/vault.json")).unwrap();
    let (ok, text) = test(&first.to_lowercase().replace('-', " "));
    assert!(ok && text.contains("This recovery key opens"), "{text}");
    let last = if first.ends_with('0') { '1' } else { '0' };
    let typo = format!("{}{last}", &first[..first.len() - 1]);
    let (ok, text) = test(&typo);
    assert!(!ok && text.contains("recovery key"), "{text}");
    assert_eq!(fs::read(dir.join("v/vault.json")).unwrap(), config);

    let (ok, text) = flk(dir, &["new-recovery-key", "v"]);
    assert!(ok, "{text}");
    let second = recovery_key(&text);
    assert!(!recover(&first) && recover(&second));
    let (ok, text) = test(&first);
    assert!(
        !ok && text.contains("Only the newest recovery key works"),
        "{text}"
    );
    assert!(test(&second).0);

    let input = format!("{PASSWORD}\nanother password\n");
    let (ok, text) = flk_with(dir, &["replace-keys", "v"], &input);
    assert!(ok && text.contains("Encrypted 1 files"), "{text}");
    let third = recovery_key(&text);
    assert!(!flk(dir, &["ls", "v"]).0, "the old password still works");
    assert!(!recover(&first) && !recover(&second) && recover(&third));
    let (ok, text) = flk(dir, &["check", "v"]);
    assert!(ok && text.contains("Checked 1 files"), "{text}");
}

#[test]
fn check_and_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let run = |args: &[&str]| flk(dir, args);
    let ok = |args: &[&str], expected: &str| {
        let (success, text) = run(args);
        assert!(success && text.contains(expected), "{args:?}: {text}");
    };
    let fails = |args: &[&str], expected: &str| {
        let (success, text) = run(args);
        assert!(!success && text.contains(expected), "{args:?}: {text}");
    };

    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    fs::create_dir(dir.join("src")).unwrap();
    fs::write(dir.join("src/a.txt"), "hello").unwrap();
    fs::write(dir.join("src/b.bin"), &big).unwrap();
    ok(&["create", "v"], "RECOVERY KEY");
    ok(&["import", "v", "src"], "Imported 2 files");

    ok(&["check", "v"], "No problems found");
    ok(&["backup", "v", "b"], "2 files copied, 0 unchanged");
    ok(&["backup", "v", "b"], "0 files copied, 2 unchanged");

    // Never into the vault or over something else.
    fails(&["backup", "v", "v/new"], "into itself");
    assert!(!dir.join("v/new").exists());
    fails(&["backup", "v", "src"], "holds something else");
    assert_eq!(fs::read(dir.join("src/a.txt")).unwrap(), b"hello");

    // Damage is reported, and does not reach the backup.
    let stored = largest_stored_file(&dir.join("v"));
    let mut bytes = fs::read(&stored).unwrap();
    bytes[70_000] ^= 1;
    fs::write(&stored, bytes).unwrap();
    fails(&["check", "v"], "/src/b.bin: damaged");
    fails(&["backup", "v", "b"], "/src/b.bin: damaged");
    ok(&["check", "b"], "No problems found");

    // The backup is a vault that can be read.
    ok(&["export", "b", "out"], "");
    assert_eq!(fs::read(dir.join("out/src/b.bin")).unwrap(), big);
}

#[test]
fn doubts_and_omissions_are_told() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    assert!(flk(dir, &["create", "v"]).0);
    fs::create_dir(dir.join("other")).unwrap();
    fs::write(dir.join("Plan.txt"), "upper").unwrap();
    fs::write(dir.join("other/plan.txt"), "lower").unwrap();
    for file in ["Plan.txt", "other/plan.txt"] {
        let (ok, text) = flk(dir, &["import", "v", file]);
        assert!(ok, "{text}");
    }
    let (ok, text) = flk(dir, &["export", "v", "out"]);
    assert!(!ok && text.contains("/plan.txt: another item has the same name"));
    assert_eq!(
        fs::read_to_string(dir.join("out/Plan.txt")).unwrap(),
        "upper"
    );

    // Damage in the password entry of vault.json: the spare still opens it.
    let (ok, text) = flk(dir, &["ls", "v"]);
    assert!(ok && !text.contains("Warning"), "{text}");
    let config = dir.join("v/vault.json");
    let json = fs::read_to_string(&config).unwrap();
    let at = json.find("wrapped_key").unwrap() + "wrapped_key\": \"".len();
    let other = if &json[at..=at] == "A" { "B" } else { "A" };
    fs::write(
        &config,
        format!("{}{other}{}", &json[..at], &json[at + 1..]),
    )
    .unwrap();
    let (ok, text) = flk(dir, &["ls", "v"]);
    assert!(ok && text.contains("Warning"), "{text}");
    assert!(flk(dir, &["new-recovery-key", "v"]).0);
    let (ok, text) = flk(dir, &["ls", "v"]);
    assert!(ok && !text.contains("Warning"), "{text}");
}

#[test]
fn earlier_versions_from_a_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    assert!(flk(dir, &["create", "v"]).0);
    fs::write(dir.join("plan.txt"), "first").unwrap();
    assert!(flk(dir, &["import", "v", "plan.txt"]).0);
    assert!(flk(dir, &["backup", "v", "b"]).0);
    let (ok, text) = flk(dir, &["versions", "b"]);
    assert!(ok && text.contains("No earlier versions"), "{text}");

    fs::write(dir.join("plan.txt"), "second").unwrap();
    assert!(flk(dir, &["import", "v", "plan.txt", "--replace"]).0);
    assert!(flk(dir, &["backup", "v", "b"]).0);
    let (ok, text) = flk(dir, &["versions", "b"]);
    assert!(ok && text.contains("1 files"), "{text}");
    let version = text.split("  ").next().unwrap().trim().to_string();

    let (ok, text) = flk(dir, &["export", &version, "old", "--backup"]);
    assert!(ok, "{text}");
    assert_eq!(
        fs::read_to_string(dir.join("old/plan.txt")).unwrap(),
        "first"
    );
    let (ok, text) = flk(dir, &["ls", "b", "--backup"]);
    assert!(ok && text.contains("/plan.txt"), "{text}");
}
