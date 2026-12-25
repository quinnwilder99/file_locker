//! The checker: after the power cut or the pulled drive, compares what is on
//! the disk with what the log says must be there (see `model`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use vault_core::{EntryKind, Error, Vault};

use crate::model::{apply, content, temp_of, Expected, Log, Op};

/// Where the files are read: a vault, opened as an unlock would (which
/// repairs interrupted changes), or a plain folder, for comparison.
pub enum Store {
    Vault(Box<Vault>),
    Plain(PathBuf),
}

pub enum Read {
    Missing,
    Bytes(Vec<u8>),
    /// The file is there but cannot be read: damaged.
    Damaged(String),
}

impl Store {
    fn read(&self, path: &str) -> Read {
        match self {
            Store::Vault(vault) => {
                let result = (|| {
                    let mut file = vault.open_file(&format!("/{path}"))?;
                    let mut bytes = vec![0; file.len() as usize];
                    let mut done = 0;
                    while done < bytes.len() {
                        match file.read_at(done as u64, &mut bytes[done..])? {
                            0 => break,
                            n => done += n,
                        }
                    }
                    bytes.truncate(done);
                    Ok::<_, Error>(bytes)
                })();
                match result {
                    Ok(bytes) => Read::Bytes(bytes),
                    Err(Error::NotFound(_)) => Read::Missing,
                    Err(e) => Read::Damaged(e.to_string()),
                }
            }
            Store::Plain(root) => match fs::read(root.join(path.replace('/', "\\"))) {
                Ok(bytes) => Read::Bytes(bytes),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Read::Missing,
                Err(e) => Read::Damaged(e.to_string()),
            },
        }
    }

    /// Every file and folder under `folder`, relative to it.
    fn walk(&self, folder: &str) -> Result<Vec<(String, bool)>> {
        let mut out = Vec::new();
        let mut todo = vec![String::new()];
        while let Some(sub) = todo.pop() {
            let here = if sub.is_empty() {
                folder.to_string()
            } else {
                format!("{folder}/{sub}")
            };
            let entries: Vec<(String, bool)> = match self {
                Store::Vault(vault) => vault
                    .list(&format!("/{here}"))?
                    .into_iter()
                    .map(|e| (e.name, e.kind == EntryKind::Dir))
                    .collect(),
                Store::Plain(root) => fs::read_dir(root.join(here.replace('/', "\\")))?
                    .map(|e| {
                        let e = e?;
                        Ok((
                            e.file_name().to_string_lossy().into_owned(),
                            e.file_type()?.is_dir(),
                        ))
                    })
                    .collect::<std::io::Result<_>>()?,
            };
            for (name, is_dir) in entries {
                let rel = if sub.is_empty() {
                    name
                } else {
                    format!("{sub}/{name}")
                };
                if is_dir {
                    todo.push(rel.clone());
                }
                out.push((rel, is_dir));
            }
        }
        Ok(out)
    }
}

#[derive(Default, Debug)]
pub struct Report {
    /// Broken promises.
    pub violations: Vec<String>,
    /// Allowed, but worth knowing.
    pub notes: Vec<String>,
    pub confirmed: usize,
    pub files: usize,
}

/// Checks one run. `damaged` lists what the vault's check found damaged,
/// as paths relative to the drive.
pub fn verify(log: &Log, store: &Store, damaged: &[String]) -> Result<Report> {
    let seed = log.seed;
    let expected = Expected::from(log);
    let pending = log.pending.as_ref();
    let at = |p: &str| format!("{}/{p}", log.folder);
    let mut r = Report {
        confirmed: log.done.len(),
        ..Report::default()
    };
    if let Some((n, op)) = pending {
        r.notes.push(format!(
            "Under way when it stopped: operation {n}, {}.",
            op.to_line()
        ));
    }

    // What may be damaged: a file being rewritten from the start, or a save's
    // temporary file.
    let mut may_be_damaged: BTreeSet<String> = expected.saved.keys().map(|p| temp_of(p)).collect();
    if let Some((_, op @ (Op::New { .. } | Op::Save { .. }))) = pending {
        may_be_damaged.insert(temp_of(op.path()));
        if matches!(op, Op::New { .. }) {
            may_be_damaged.insert(op.path().to_string());
        }
    }

    for (path, before) in &expected.edited {
        r.files += 1;
        let actual = store.read(&at(path));
        let under_way = pending.filter(|(_, op)| op.path() == path);
        let actual = match actual {
            Read::Bytes(bytes) => bytes,
            Read::Missing => {
                r.violations.push(format!(
                    "{path}: missing, although it was saved and confirmed"
                ));
                continue;
            }
            Read::Damaged(why) if may_be_damaged.contains(path) => {
                r.notes.push(format!(
                    "{path}: damaged ({why}); allowed, it was being rewritten from the start"
                ));
                continue;
            }
            Read::Damaged(why) => {
                r.violations.push(format!("{path}: damaged: {why}"));
                continue;
            }
        };
        match under_way {
            Some((_, Op::New { .. })) => {
                if actual != *before {
                    r.notes.push(format!(
                        "{path}: was being rewritten from the start; it holds {} bytes",
                        actual.len()
                    ));
                }
            }
            Some((n, op)) => {
                let after = apply(seed, *n, op, Some(before));
                if let Some(problem) = either(before, &after, &actual) {
                    r.violations.push(format!(
                        "{path}: {problem} (it was being changed: {})",
                        op.to_line()
                    ));
                } else if actual != *before {
                    let how = if actual == after { "fully" } else { "partly" };
                    r.notes
                        .push(format!("{path}: the change under way was {how} saved"));
                }
            }
            None => {
                if actual != *before {
                    r.violations
                        .push(format!("{path}: {}", difference(before, &actual)));
                }
            }
        }
    }

    // Saved and deleted files: any complete earlier version, never a mix.
    let mut saved = expected.saved.clone();
    if let Some((n, op)) = pending {
        match op {
            Op::Save { path, size } => saved
                .entry(path.clone())
                .or_insert_with(|| vec![None])
                .push(Some((*n, *size))),
            Op::Delete { path } => saved
                .entry(path.clone())
                .or_insert_with(|| vec![None])
                .push(None),
            _ => {}
        }
    }
    for (path, states) in &saved {
        r.files += 1;
        let confirmed = expected.saved.get(path).map_or(&[None][..], |s| &s[..]);
        let last = confirmed.last().copied().flatten();
        match store.read(&at(path)) {
            Read::Missing => {
                if last.is_some() {
                    r.notes.push(format!(
                        "{path}: missing; the save that made it was not on the disk yet"
                    ));
                }
            }
            Read::Damaged(why) => r.violations.push(format!("{path}: damaged: {why}")),
            Read::Bytes(bytes) => {
                let found = states.iter().rposition(|s| {
                    s.is_some_and(|(n, size)| {
                        size == bytes.len() as u64 && content(seed, n, size) == bytes
                    })
                });
                match found {
                    None => r.violations.push(format!(
                        "{path}: none of its saved versions ({} bytes, a mix or damaged)",
                        bytes.len()
                    )),
                    Some(i) => {
                        let newest = confirmed.len() - 1;
                        if i < newest {
                            r.notes.push(format!(
                                "{path}: an earlier version ({} saves back); the newest saves were not on the disk yet",
                                newest - i
                            ));
                        }
                    }
                }
            }
        }
    }

    // Nothing else may appear.
    let mut known: BTreeSet<String> = expected.edited.keys().cloned().collect();
    known.extend(saved.keys().cloned());
    known.extend(saved.keys().map(|p| temp_of(p)));
    if let Some((_, op)) = pending {
        known.insert(op.path().to_string());
        known.insert(temp_of(op.path()));
    }
    for (path, is_dir) in store.walk(&log.folder).context("listing the test folder")? {
        let allowed = if is_dir {
            path.len() == 2 && path.starts_with('d')
        } else {
            known.contains(&path)
        };
        if !allowed {
            r.violations.push(format!("{path}: should not be there"));
        }
    }

    for problem in damaged {
        if let Some(rel) = problem.strip_prefix(&format!("{}/", log.folder)) {
            if !may_be_damaged.contains(rel) && !r.violations.iter().any(|v| v.starts_with(rel)) {
                r.violations
                    .push(format!("{rel}: reported damaged by the vault check"));
            }
        }
    }
    Ok(r)
}

/// Checks that `actual` is `before` or `after`, or a mix at any point of
/// them, as a change half saved can be. `None` if it is.
fn either(before: &[u8], after: &[u8], actual: &[u8]) -> Option<String> {
    if actual.len() != before.len() && actual.len() != after.len() {
        return Some(format!(
            "{} bytes long, neither the {} before nor the {} after the change",
            actual.len(),
            before.len(),
            after.len()
        ));
    }
    let bad = actual
        .iter()
        .enumerate()
        .position(|(i, b)| before.get(i) != Some(b) && after.get(i) != Some(b));
    bad.map(|i| format!("byte {i} is neither the old nor the new one"))
}

fn difference(want: &[u8], got: &[u8]) -> String {
    if want.len() != got.len() {
        return format!("{} bytes long instead of {}", got.len(), want.len());
    }
    let i = want.iter().zip(got).position(|(a, b)| a != b).unwrap_or(0);
    format!(
        "differs from byte {i} on ({} bytes differ)",
        want.iter().zip(got).filter(|(a, b)| a != b).count()
    )
}

/// The logs in `path` (a log file, or a folder of them) that were not
/// verified yet.
pub fn pending_logs(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut logs: Vec<PathBuf> = fs::read_dir(path)
        .with_context(|| format!("reading {}", path.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "log"))
        .filter(|p| !p.with_extension("passed").exists() && !p.with_extension("failed").exists())
        .collect();
    logs.sort();
    Ok(logs)
}
