//! Real power-cut and pulled-drive tests for File Locker vaults. See
//! `docs/POWER-TESTS.md`. Not part of the installed app.

mod model;
mod run;
mod verify;

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use vault_core::Vault;
use verify::{pending_logs, verify, Store};

#[derive(Parser)]
#[command(
    name = "flk-power-test",
    about = "Tests that File Locker keeps what it confirmed saved through a power cut or a pulled drive"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Keep changing files in a folder on the unlocked vault's drive until
    /// stopped by the power cut or the pulled drive.
    Run {
        /// The vault's drive, such as V:\ (or a plain folder, for comparison).
        target: PathBuf,
        /// Folder for the logs, on another drive than the one under test.
        #[arg(long)]
        log: PathBuf,
        /// Stop after this many seconds instead.
        #[arg(long)]
        seconds: Option<u64>,
        #[arg(long, hide = true)]
        quiet: bool,
    },
    /// After the cut: check that every confirmed change is there. The vault
    /// must be locked; it is opened as an unlock would, which repairs it.
    Verify {
        /// The vault folder (not its drive).
        #[arg(long, conflicts_with = "plain", required_unless_present = "plain")]
        vault: Option<PathBuf>,
        /// Instead, the root of a plain drive the run wrote to, such as E:\.
        #[arg(long)]
        plain: Option<PathBuf>,
        /// The log folder (checks every log not checked yet), or one log.
        #[arg(long)]
        log: PathBuf,
        /// Read the password from the first line of standard input.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Mount a vault until killed (for the automated tests).
    #[command(hide = true)]
    Mount { vault: PathBuf },
}

fn main() -> ExitCode {
    match main_() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("\nflk-power-test: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn read_line() -> Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    io::stdin().lock().read_line(&mut line)?;
    let trimmed = line
        .trim_end_matches(['\r', '\n'])
        .trim_start_matches('\u{feff}')
        .to_string();
    Ok(Zeroizing::new(trimmed))
}

fn main_() -> Result<ExitCode> {
    match Cli::parse().command {
        Command::Run {
            target,
            log,
            seconds,
            quiet,
        } => {
            let n = run::run(&run::Options {
                target,
                log_dir: log,
                seconds,
                quiet,
            })?;
            println!("\nStopped after {n} confirmed changes.");
            Ok(ExitCode::SUCCESS)
        }
        Command::Mount { vault } => {
            let password = read_line()?;
            let vault = Vault::unlock(&vault, password.as_bytes())?;
            let mounted = flk_mount::mount_on_free_letter(vault, None)?;
            println!("Mounted at {}", mounted.mount_point());
            io::stdout().flush()?;
            loop {
                std::thread::park();
            }
        }
        Command::Verify {
            vault,
            plain,
            log,
            password_stdin,
        } => {
            let logs = pending_logs(&log)?;
            if logs.is_empty() {
                bail!("no logs left to check in {}", log.display());
            }
            let (store, damaged) = match (vault, plain) {
                (Some(folder), _) => {
                    let password = if password_stdin {
                        read_line()?
                    } else {
                        Zeroizing::new(rpassword::prompt_password("Vault password: ")?)
                    };
                    println!("Opening the vault (this repairs changes that were cut short)...");
                    let vault = Vault::unlock(&folder, password.as_bytes())
                        .with_context(|| format!("opening {}", folder.display()))?;
                    println!("Checking every file in the vault...");
                    let report = vault.check_contents(&mut |_| true)?;
                    for repaired in &report.repaired {
                        println!("  repaired: {repaired}");
                    }
                    let damaged: Vec<String> = report
                        .problems
                        .iter()
                        .map(|p| p.path.trim_start_matches('/').to_string())
                        .collect();
                    for p in &report.problems {
                        println!("  damaged: {} ({})", p.path, p.what);
                    }
                    (Store::Vault(Box::new(vault)), damaged)
                }
                (None, Some(root)) => (Store::Plain(root), Vec::new()),
                (None, None) => unreachable!("clap requires one"),
            };
            let mut failed = 0;
            for path in &logs {
                let text = fs::read_to_string(path)?;
                let log = model::Log::parse(&text).map_err(anyhow::Error::msg)?;
                let report = verify(&log, &store, &damaged)?;
                let passed = report.violations.is_empty();
                let mut out = format!(
                    "{}: {} — {} confirmed changes, {} files\n",
                    path.file_name().unwrap_or_default().to_string_lossy(),
                    if passed { "PASSED" } else { "FAILED" },
                    report.confirmed,
                    report.files
                );
                for v in &report.violations {
                    out += &format!("  BROKEN: {v}\n");
                }
                for n in &report.notes {
                    out += &format!("  note: {n}\n");
                }
                print!("{out}");
                fs::write(
                    path.with_extension(if passed { "passed" } else { "failed" }),
                    &out,
                )?;
                failed += usize::from(!passed);
            }
            if failed > 0 {
                println!("\n{failed} of {} runs FAILED. Keep the vault and the logs as they are, and report them.", logs.len());
                return Ok(ExitCode::from(1));
            }
            println!("\nAll {} runs PASSED.", logs.len());
            Ok(ExitCode::SUCCESS)
        }
    }
}
