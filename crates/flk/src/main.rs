//! `flk`: create, fill, read and manage file_locker vaults from the command line.

use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use vault_core::{CheckReport, EntryKind, KdfParams, Problem, Progress, RecoveryKey, Stats, Vault};
use zeroize::Zeroizing;

const MIN_PASSWORD_CHARS: usize = 8;
/// How long unlocking should take on the machine that creates the vault.
const KDF_TARGET: Duration = Duration::from_secs(1);

#[derive(Parser)]
#[command(
    name = "flk",
    version,
    about = "Encrypted folder vaults",
    after_help = "Paths inside a vault use / or \\ and may omit the leading /. \
                  In Git Bash, write proj/a.txt rather than /proj/a.txt: \
                  Git Bash rewrites arguments that start with /."
)]
struct Cli {
    /// Read passwords and recovery keys from stdin, one per line, instead of prompting.
    #[arg(long, global = true)]
    password_stdin: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new, empty vault and show its recovery key.
    Create { vault: PathBuf },
    /// Encrypt a file or folder into the vault.
    Import {
        vault: PathBuf,
        source: PathBuf,
        /// Vault folder to import into.
        #[arg(long, default_value = "/")]
        to: String,
        /// Replace a file or folder of the same name (e.g. after editing an export).
        #[arg(long)]
        replace: bool,
    },
    /// Decrypt a vault file or folder into a new folder on disk.
    Export {
        vault: PathBuf,
        dest: PathBuf,
        /// Vault file or folder to export.
        #[arg(long, default_value = "/")]
        from: String,
        /// Open read-only, as for a backup or an earlier version of one.
        #[arg(long)]
        backup: bool,
    },
    /// List a vault folder.
    Ls {
        vault: PathBuf,
        #[arg(default_value = "/")]
        path: String,
        #[arg(short, long)]
        recursive: bool,
        /// Open read-only, as for a backup or an earlier version of one.
        #[arg(long)]
        backup: bool,
    },
    /// Unlock the vault as a drive letter until Ctrl+C, then lock it.
    Mount {
        vault: PathBuf,
        /// Drive letter to use, like V: (default: the highest free letter).
        #[arg(long)]
        drive: Option<String>,
        /// Open the drive in Explorer once it is mounted.
        #[arg(long)]
        open: bool,
        /// Open read-only, as for a backup or an earlier version of one.
        #[arg(long)]
        backup: bool,
    },
    /// Delete a file, or a folder and everything in it, from the vault.
    Rm { vault: PathBuf, path: String },
    /// Rename or move a file or folder inside the vault.
    Mv {
        vault: PathBuf,
        from: String,
        to: String,
    },
    /// Read everything in the vault and report any damage. Lock the vault first.
    Check { vault: PathBuf },
    /// Make or update an encrypted, verified backup in its own folder. Lock the vault first.
    Backup {
        vault: PathBuf,
        /// A new or empty folder, or an earlier backup of this vault.
        dest: PathBuf,
    },
    /// List the earlier versions kept in a backup: files that later backups
    /// replaced or removed. Open one with --backup, like `flk mount --backup`.
    Versions { backup: PathBuf },
    /// Change the vault password.
    Passwd { vault: PathBuf },
    /// Open the vault with its recovery key and set a new password.
    Recover { vault: PathBuf },
    /// Check that a recovery key opens the vault, without changing anything.
    TestRecoveryKey { vault: PathBuf },
    /// Make a new recovery key; the old one stops working. If someone else may
    /// know the old one, use replace-keys.
    NewRecoveryKey { vault: PathBuf },
    /// Encrypt everything anew, with a new password and recovery key, in case
    /// someone knows the old ones. Needs free space for a second copy of the
    /// vault while it runs. Lock the vault first.
    ReplaceKeys { vault: PathBuf },
}

/// Prints warnings from the mount layer (damaged files, I/O errors) to stderr.
struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!("flk: {}", record.args());
        }
    }

    fn flush(&self) {}
}

fn main() -> ExitCode {
    static LOGGER: StderrLogger = StderrLogger;
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(log::LevelFilter::Warn);
    }
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let input = SecretInput {
        from_stdin: cli.password_stdin,
    };
    match cli.command {
        Command::Create { vault } => create(&vault, &input),
        Command::Import {
            vault,
            source,
            to,
            replace,
        } => {
            let vault = unlock(&vault, &input)?;
            let stats = if replace {
                vault.import_replacing(&source, &to)
            } else {
                vault.import(&source, &to)
            }
            .with_context(|| format!("importing {}", source.display()))?;
            report("Imported", &stats);
            Ok(())
        }
        Command::Mount {
            vault,
            drive,
            open,
            backup,
        } => mount(&vault, drive, open, backup, &input),
        Command::Versions { backup } => {
            let versions = Vault::backup_versions(&backup);
            if versions.is_empty() {
                println!("No earlier versions in {}.", backup.display());
            }
            for v in versions {
                println!("{}  {} files, {} bytes", v.path.display(), v.files, v.bytes);
            }
            println!(
                "Earlier versions are kept for {} days.",
                vault_core::KEEP_DAYS
            );
            Ok(())
        }
        Command::Rm { vault, path } => {
            let stats = unlock(&vault, &input)?
                .remove(&path)
                .with_context(|| format!("removing {path}"))?;
            println!("Removed {} files and {} folders.", stats.files, stats.dirs);
            Ok(())
        }
        Command::Mv { vault, from, to } => {
            unlock(&vault, &input)?
                .rename(&from, &to)
                .with_context(|| format!("moving {from} to {to}"))?;
            println!("Moved {from} to {to}.");
            Ok(())
        }
        Command::Export {
            vault,
            dest,
            from,
            backup,
        } => {
            let vault = open(&vault, &input, backup)?;
            let stats = vault
                .export(&from, &dest)
                .with_context(|| format!("exporting to {}", dest.display()))?;
            report("Exported", &stats);
            if stats.not_exported.is_empty() {
                return Ok(());
            }
            println!("Not exported (rename with `flk mv`):");
            print_problems(&stats.not_exported);
            bail!(
                "not everything was exported: {} left out",
                stats.not_exported.len()
            )
        }
        Command::Ls {
            vault,
            path,
            recursive,
            backup,
        } => print_tree(&open(&vault, &input, backup)?, &path, recursive),
        Command::Check { vault } => {
            let check = unlock(&vault, &input)?.check_contents(&mut show_progress())?;
            eprintln!();
            for what in &check.repaired {
                println!("Repaired: {what}.");
            }
            finish_check(&check)
        }
        Command::Backup { vault, dest } => {
            let report = unlock(&vault, &input)?
                .back_up(&dest, &mut show_progress())
                .map_err(|e| match e {
                    vault_core::Error::AlreadyExists(_) => {
                        anyhow::anyhow!("it holds something else than a backup of this vault")
                    }
                    e => e.into(),
                })
                .with_context(|| format!("backing up to {}", dest.display()))?;
            eprintln!();
            println!(
                "Backed up to {}: {} files copied, {} unchanged, {} removed.",
                dest.display(),
                report.copied,
                report.unchanged,
                report.removed
            );
            if report.versioned > 0 {
                println!(
                    "{} replaced or deleted files are kept as an earlier version for {} days: flk versions {}",
                    report.versioned,
                    vault_core::KEEP_DAYS,
                    dest.display()
                );
            }
            if report.kept_old_keys {
                println!("The backup still has the vault's old keys and files, because the vault is damaged.");
            }
            if report.kept > 0 {
                println!(
                    "{} stored files that are no longer in the vault were kept in the backup, to be safe.",
                    report.kept
                );
            }
            finish_check(&report.check)
        }
        Command::Passwd { vault } => {
            let mut vault = unlock(&vault, &input)?;
            let password = input.new_password()?;
            vault.change_password(password.as_bytes())?;
            println!("Password changed. Your recovery key is unchanged.");
            Ok(())
        }
        Command::NewRecoveryKey { vault } => {
            let recovery = unlock(&vault, &input)?.replace_recovery_key()?;
            println!("The old recovery key no longer opens this vault.\n");
            show_recovery_key(&recovery, &input)
        }
        Command::ReplaceKeys { vault } => {
            let mut vault = unlock(&vault, &input)?;
            let password = input.new_password()?;
            let report = vault
                .replace_keys(password.as_bytes(), &mut show_progress())
                .context("the vault still has its old keys")?;
            eprintln!();
            let Some(recovery) = report.recovery else {
                print_problems(&report.problems);
                bail!("the vault is damaged and still has its old keys. Restore or delete what is damaged, then try again");
            };
            println!("Encrypted {} files with new keys. The old password and recovery key no longer open this vault.", report.files);
            println!("Copies made before, such as backups, still open with them: back up again, and delete copies you do not need.");
            if report.leftovers {
                println!(
                    "Some of the old files could not be deleted yet; the next unlock tries again."
                );
            }
            println!();
            show_recovery_key(&recovery, &input)
        }
        Command::Recover { vault: path } => {
            let text = input.secret("Recovery key: ")?;
            let recovery = RecoveryKey::parse(&text)?;
            let mut vault = Vault::unlock_with_recovery_key(&path, &recovery)?;
            let password = input.new_password()?;
            vault.change_password(password.as_bytes())?;
            println!("New password set. Your recovery key is unchanged.");
            Ok(())
        }
        Command::TestRecoveryKey { vault: path } => {
            let text = input.secret("Recovery key: ")?;
            let recovery = RecoveryKey::parse(&text)?;
            match Vault::check_recovery_key(&path, &recovery) {
                Ok(()) => {
                    println!("This recovery key opens {}.", path.display());
                    Ok(())
                }
                Err(vault_core::Error::WrongRecoveryKey) => bail!(
                    "this recovery key does not open {}. Only the newest recovery key works.",
                    path.display()
                ),
                Err(e) => Err(e.into()),
            }
        }
    }
}

fn create(path: &Path, input: &SecretInput) -> Result<()> {
    let password = input.new_password()?;
    eprintln!("Tuning password protection for this PC...");
    let kdf = KdfParams::DEFAULT.calibrate(KDF_TARGET)?;
    eprintln!("Creating vault...");
    let (_, recovery) = Vault::create(path, password.as_bytes(), kdf)
        .with_context(|| format!("creating {}", path.display()))?;
    println!("Vault created at {}\n", path.display());
    show_recovery_key(&recovery, input)
}

/// Shows a new recovery key and makes sure that it was written down.
fn show_recovery_key(recovery: &RecoveryKey, input: &SecretInput) -> Result<()> {
    println!("RECOVERY KEY: write it down and keep it somewhere safe, away from this computer.");
    println!(
        "It is the only way back in if you forget your password. It will not be shown again.\n"
    );
    println!("    {}\n", recovery.to_display_string().as_str());

    if !input.from_stdin {
        loop {
            let typed = input.secret("Type the recovery key to confirm you saved it: ")?;
            match RecoveryKey::parse(&typed) {
                Ok(key) if key == *recovery => break,
                Ok(_) => eprintln!("That is a valid key, but not this vault's. Try again."),
                Err(e) => eprintln!("{e}. Try again."),
            }
        }
        println!("Recovery key confirmed.");
    }
    Ok(())
}

fn mount(
    path: &Path,
    drive: Option<String>,
    show: bool,
    backup: bool,
    input: &SecretInput,
) -> Result<()> {
    let vault = open(path, input, backup)?;
    let mounted = match drive {
        Some(d) => {
            let drive = format!("{}:", d.trim_end_matches([':', '\\', '/']).to_uppercase());
            flk_mount::mount(vault, &drive)?
        }
        None => flk_mount::mount_on_free_letter(vault, None)?,
    };
    let drive = mounted.mount_point().to_string();
    let how = if backup { " (read-only)" } else { "" };
    println!("Unlocked at {drive}\\{how}  Press Ctrl+C to lock.");
    if show {
        let _ = std::process::Command::new("explorer.exe")
            .arg(format!("{drive}\\"))
            .spawn();
    }
    let (tx, rx) = std::sync::mpsc::channel();
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })
    .context("installing the Ctrl+C handler")?;
    let _ = rx.recv();
    mounted.unmount();
    println!("Locked.");
    Ok(())
}

/// Unlocks, or with `backup` opens read-only.
fn open(path: &Path, input: &SecretInput, backup: bool) -> Result<Vault> {
    if !backup {
        return unlock(path, input);
    }
    let password = input.secret("Password: ")?;
    eprintln!("Opening...");
    Vault::open_backup(path, password.as_bytes())
        .with_context(|| format!("opening {}", path.display()))
}

fn unlock(path: &Path, input: &SecretInput) -> Result<Vault> {
    let password = input.secret("Password: ")?;
    eprintln!("Unlocking...");
    let vault = Vault::unlock(path, password.as_bytes())
        .with_context(|| format!("unlocking {}", path.display()))?;
    if vault.keys_in_doubt() {
        eprintln!("Warning: the two copies of the vault's key file differ, so one is damaged. Set a new recovery key soon: flk new-recovery-key");
    }
    Ok(vault)
}

fn print_tree(vault: &Vault, path: &str, recursive: bool) -> Result<()> {
    for entry in vault.list(path)? {
        let full = format!("{}/{}", path.trim_end_matches(['/', '\\']), entry.name);
        match entry.kind {
            EntryKind::Dir => {
                println!("{:>14}  {full}/", "<dir>");
                if recursive {
                    print_tree(vault, &full, true)?;
                }
            }
            EntryKind::File => println!("{:>14}  {full}", entry.size.unwrap_or_default()),
        }
    }
    Ok(())
}

/// Prints a percentage to stderr whenever it changes.
fn show_progress() -> impl FnMut(&Progress) -> bool {
    let mut shown = None;
    move |p| {
        let percent = (p.done * 100).checked_div(p.total).unwrap_or(100);
        if shown != Some(percent) {
            shown = Some(percent);
            eprint!("\r{percent:3} %");
        }
        true
    }
}

fn print_problems(problems: &[Problem]) {
    for problem in problems {
        println!("  {}: {}", problem.path, problem.what);
    }
}

fn finish_check(check: &CheckReport) -> Result<()> {
    println!(
        "Checked {} files and {} folders ({} bytes).",
        check.files, check.folders, check.bytes
    );
    if check.problems.is_empty() {
        println!("No problems found.");
        return Ok(());
    }
    print_problems(&check.problems);
    bail!("problems found: {}", check.problems.len())
}

fn report(verb: &str, stats: &Stats) {
    println!(
        "{verb} {} files and {} folders ({} bytes).",
        stats.files, stats.dirs, stats.bytes
    );
    if !stats.skipped.is_empty() {
        println!("Skipped (links and other special files are not imported):");
        for path in &stats.skipped {
            println!("  {}", path.display());
        }
    }
}

struct SecretInput {
    from_stdin: bool,
}

impl SecretInput {
    fn secret(&self, prompt: &str) -> Result<Zeroizing<String>> {
        if self.from_stdin {
            let mut line = Zeroizing::new(String::new());
            if io::stdin().lock().read_line(&mut line)? == 0 {
                bail!("expected another line on stdin");
            }
            let trimmed = line.trim_end_matches(['\r', '\n']).len();
            line.truncate(trimmed);
            // Windows PowerShell prefixes piped text with a UTF-8 byte-order mark.
            if line.starts_with('\u{feff}') {
                line.drain(..'\u{feff}'.len_utf8());
            }
            Ok(line)
        } else {
            Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
        }
    }

    fn new_password(&self) -> Result<Zeroizing<String>> {
        let password = self.secret("New password: ")?;
        if password.chars().count() < MIN_PASSWORD_CHARS {
            bail!("password must be at least {MIN_PASSWORD_CHARS} characters");
        }
        if !self.from_stdin && *self.secret("Repeat password: ")? != *password {
            bail!("passwords do not match");
        }
        Ok(password)
    }
}
