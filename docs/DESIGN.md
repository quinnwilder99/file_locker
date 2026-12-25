# file_locker — Design

Status: draft · 2026-10-18

## Goal

Lock folders and files on Windows so they stay unreadable at rest, on this PC or any other, while
using them feels as smooth as BitLocker: enter a password, a drive letter appears, work normally,
lock it and it's gone. Target platform is Windows 10/11, including **Home editions**, which ship
without full BitLocker.

## Threat model

**Protects against**
- A lost or stolen laptop, disk or USB stick.
- Someone reading the vault from another machine, another OS (Linux live USB), or with raw disk tools.
- Someone on this PC while the vault is locked.
- Tampering with vault contents: modified, truncated, reordered or extended file data, altered
  names, and entries moved between folders are all detected (see Crypto). **Not** detected:
  swapping two whole encrypted files with each other, or restoring an older copy of a file
  (rollback). File contents are not bound to their name, which keeps renames cheap; Cryptomator
  makes the same trade-off.

**Does not protect against**
- Malware or another user on the PC *while the vault is unlocked* (same as BitLocker).
- Keyloggers capturing the password.
- Plaintext copies a user makes outside the vault, or originals that were "moved in" but remain
  recoverable on disk (see Import).
- Someone with the vault folder sees the number of files and folders and the tree's shape, each
  file's exact size, each name's length, file dates (kept as the encrypted files' own dates), and
  which files change when. Contents and names are not visible.
- Copies Windows and apps make *outside* the vault while it is mounted: Explorer's thumbnail cache,
  Recent files and jump lists, apps' own temp and autosave files, and the pagefile, all on the
  (unencrypted, on Home editions) system drive. Entries on the mounted drive are marked "not
  content indexed" so Windows Search skips them. BitLocker avoids this class of leak by encrypting
  the whole system drive; a folder vault cannot.

## Architecture

```
 Explorer / any app
        │  (plain files on V:)
        ▼
 ┌──────────────────────┐
 │ WinFsp mount (V:)    │  user-mode filesystem, decrypts/encrypts on the fly
 ├──────────────────────┤
 │ Vault core           │  path ↔ encrypted name mapping, chunked file crypto
 ├──────────────────────┤
 │ Key manager          │  Argon2id, key slots, recovery key, zeroization
 └──────────────────────┘
        │  (ciphertext only)
        ▼
 Vault folder on NTFS / exFAT / USB / cloud-synced folder
```

### Why per-file encryption, not one container file

WinFsp works at the *filesystem* level, not the block-device level. A single encrypted container
file (VeraCrypt-style) would need either a kernel block driver (signing, high risk) or our own
filesystem implementation inside the container. Instead we use the model proven by Cryptomator:
the vault is an ordinary folder of individually encrypted files with encrypted names, and the WinFsp
layer presents the decrypted view.

Trade-offs accepted:
- ➕ No filesystem to write; the host filesystem handles allocation, journaling, crash safety.
- ➕ Corruption is limited to one file; vaults sync well with OneDrive/Dropbox (only changed files).
- ➖ File count, exact sizes, name lengths, dates and tree shape are visible (listed in the threat
  model).

## Vault layout

```
MyVault/
  vault.json            format version, KDF params, key slots (no secrets in clear)
  vault.json.bak        identical backup, written first on every change
  d/<2 chars>/<30 chars>/   one directory per vault directory, named by keyed hash of its directory ID
       <encrypted-name>.flk          encrypted file
       <encrypted-name>.flk/dir.id   marks a subdirectory, holds its directory ID
       <hash>.flks/                  entry whose encrypted name is over 220 chars:
           name.flk                    the full encrypted name
           contents.flk | dir.id       the file contents, or the subdirectory's ID
  journal/<id>.flj      undo data while a file is being changed; normally empty
  rekey.json            only once the keys were replaced (see Replacing keys); not secret
  backup.json           only in a backup (see Backup)
  versions/<date>/      only in a backup: earlier versions, each a sparse vault (see Earlier versions)
```

An empty directory's storage folder may be missing (git and some sync tools drop empty folders);
it reads as empty and is recreated on the next write. Entries left incomplete by an interrupted
write (a `.tmp` file, an entry folder without `dir.id`, a `.flks` folder without `name.flk`) are
ignored.

`dir.id` is stored in clear (random 128-bit IDs, like Cryptomator). Someone with write access to
the vault folder can therefore swap two folders' contents, or make one folder show the contents
of another: the names authenticate, because they are bound to the ID and not to the place where it is
stored. This is as undetected as swapping two whole files (see the threat model); *Check* does report
a folder that appears twice. A folder whose ID is that of a folder it is in would never end: it is
refused, and deleting it removes only the false entry (see Damaged and hostile vaults).

## Crypto

| Purpose | Choice | Notes |
|---|---|---|
| Password → key | **Argon2id**, default m = 256 MiB, t = 3, p = 4, 16-byte random salt | Params stored in `vault.json`. At creation and on each password change, `t` is raised until one derivation takes ~1 s on that machine, lanes computed in parallel (capped at 32, never lowered). |
| Master key | 64 random bytes from the OS CSPRNG | HKDF-SHA-256 derives three subkeys: content (wraps per-file keys), names (AES-SIV) and directory hashing (HMAC-SHA-256 for storage paths). |
| Key slots | Master key wrapped with AES-256-GCM under each slot's key | Slot 1: password. Slot 2: recovery key. Changing the password rewraps only slot 1, no re-encryption. |
| Recovery key | 32 random bytes, shown once as 52 Crockford-base32 chars + 4-char checksum, in 14 groups of 4 | Replaces "password recovery". Nothing in the vault can reveal the password. The checksum reports typos as typos instead of "wrong key". |
| File contents | AES-256-GCM in 64 KiB chunks; file header holds a random 32-byte per-file key wrapped by the content key | Each chunk: fresh random 12-byte nonce + 16-byte tag (0.04 % overhead). AAD = header nonce ‖ chunk index ‖ last-chunk flag. The final chunk is always shorter than a full one (possibly empty), so chunks can't be swapped, reordered, truncated or appended to undetected. |
| File names | AES-SIV (deterministic) with the parent directory ID as AAD, base64url | Deterministic so lookups work; same name in different directories encrypts differently. Encrypted names over 220 chars are stored as a SHA-256-based `.flks` stand-in plus a `name.flk` file holding the full name. Names over 255 UTF-16 units (Windows' limit) are rejected. |

Rules:
- Never reuse a nonce: every chunk write draws a new random nonce, including rewrites.
- Keys live in locked, non-pageable memory where possible, and are zeroized on lock. Implemented by
  `SecretBytes`: each key (master, subkeys, KEKs, per-file keys, recovery key) gets its own page,
  locked with `VirtualLock` and zeroized before being freed. The crypto crates' own `zeroize`
  features are on, so AES/GHASH/CMAC key schedules and Argon2 working memory are wiped too.
  Short-lived copies (the unwrapped key buffer, typed passwords) are wiped but not page-locked.
  Not page-locked either: the expanded key schedules inside cipher objects, which for an open file
  live as long as it is open (see [CRYPTO.md](CRYPTO.md) §8).
- Header and `vault.json` parsing must reject anything unexpected (see Damaged and hostile vaults).
- No custom crypto primitives; use vetted libraries only.

The exact formats, for a reviewer, are in [CRYPTO.md](CRYPTO.md), checked by an independent
decryptor in plain Python (`scripts/crypto-check/decrypt_vault.py`).

## User experience

- **Create vault:** pick a folder + password → show recovery key → require the user to confirm it.
- **Unlock:** tray icon or double-click the vault → password → mounts at the next free drive letter
  and opens Explorer.
- **Lock:** tray menu, hotkey, or automatically on sleep, Windows lock, idle timeout, sign-out, or
  USB removal. Locking unmounts, then zeroizes keys. Writes reach the vault as they happen, so
  nothing is waiting to be flushed; if an app holds a file open the user is told which file and
  which app, and asked before a manual lock. Automatic locks do not ask.
- **Import:** right-click a folder → "Move into vault". Copies into the vault, verifies, then deletes
  the originals. The UI warns that deleted originals may remain recoverable, especially on SSDs, and
  recommends creating sensitive files inside the vault from the start.
- **No WinFsp available** (e.g. a borrowed PC without admin rights): a CLI fallback can decrypt a
  vault to a chosen folder or re-encrypt it, without mounting: `flk export`, edit, then
  `flk import --replace`, which writes the new copy in full before removing the old one.
  `flk rm` and `flk mv` delete and rename inside the vault.

## Lessons from LockDir (prior-art analysis)

Static analysis of KakaSoft LockDir / Folder Protector (unpacked UPX, Delphi, build 2021-10-15) for
reference only; no code or assets are reused. Findings come from strings and imports and were not
confirmed by decompilation.

| LockDir behaviour | Our position |
|---|---|
| Default "Normal" mode is *hide and lock*, not encryption: reserved device names (`com1`), trailing-dot paths and shell CLSID disguises. Data stays plaintext on disk. | Every mode encrypts. No hiding tricks; they fail on other machines and OSes. |
| "High" mode only scrambles file headers. | No partial-encryption modes. |
| "Highest" mode is AES-256 but re-encrypts the whole folder on every lock/unlock (~15 MB/s). | On-the-fly encryption; unlock time is independent of vault size. |
| Password is recoverable ("Your password is: %s", email retrieval, rescue password tied to licence key). | The password is never stored in any reversible form. A recovery key replaces recovery. |
| Unlocking requires copying the program into the protected folder. | Vault and app are independent; a CLI fallback covers machines without the app installed. |

## Implementation

Rust (decided 2026-10-18), MSVC toolchain. Crypto comes from RustCrypto: `aes-gcm` 0.11,
`aes-siv` 0.8, `argon2` 0.6, `hkdf` 0.13, `hmac` 0.13, `sha2` 0.11; secrets are wrapped in
`zeroize::Zeroizing`.

The format is frozen by two kinds of test:
- `src/format_vectors.rs`: known-answer vectors for subkeys, storage paths, recovery-key text, name
  encryption and Argon2id. Subkeys, paths and recovery-key text were cross-checked against an
  independent Python implementation.
- `tests/format_v1.rs`: a committed vault under `tests/fixtures/v1/` that every build must still open
  (with the password and with the recovery key) and export to the exact expected files. It covers
  empty, single-chunk, exact-chunk and multi-chunk files, Unicode names, long names and an empty folder.
  Changing either means a new format version, not an edited vector.

```
crates/vault-core   library: vault format, keys, content and name encryption, random-access files
crates/flk-mount    WinFsp file system over vault-core
crates/power-test   flk-power-test: real power-cut and pulled-drive tests (not shipped)
crates/flk          CLI: create, import [--replace], export, ls, rm, mv, check, backup, versions, passwd,
                    recover, test-recovery-key, new-recovery-key, replace-keys, mount
                    (ls, export, mount take --backup)
```

Build and test: `cargo test --workspace`. CLI help: `cargo run -p flk -- --help`.
`--password-stdin` reads secrets one per line for scripting (a leading UTF-8 BOM, which Windows
PowerShell adds to piped text, is ignored).

Build requirements (Windows): Visual Studio Build Tools with the C++ workload; WinFsp 2.1 with its
**Developer** feature (`msiexec /i winfsp-2.1.msi ADDLOCAL=F.Main,F.User,F.Developer`); LLVM, for
the libclang that generates the WinFsp bindings. Running `flk mount` needs only WinFsp itself.
Mount tests skip themselves (with a message) when WinFsp is missing.

### Mounted drive (`flk mount`)

`flk mount <vault> [--drive V:] [--open]` unlocks the vault as a drive letter until Ctrl+C, then
unmounts and drops the keys. If the process is killed, WinFsp removes the drive.

How Windows semantics map onto the vault:
- **Reads and writes at any offset** go through `VaultFile`, which re-encrypts only the 64 KiB
  chunks a write touches (fresh nonce each time) and keeps the final-chunk rule, so every file stays
  valid for whole-file decryption. Handles to the same file share one `VaultFile`.
- **Case-insensitive, case-preserving names.** Exact spellings are found directly. Other spellings
  use a per-folder index (case-folded name → stored name) that this vault keeps current as it
  changes the folder, and rebuilds when the folder's modification time moves, so changes made from
  outside (another process, a sync tool) are noticed. An outside change that lands in the same
  timestamp tick as one of ours can be missed until the next change.
- **Security descriptor:** every entry reports the current user as owner, with full control for the
  user, SYSTEM and Administrators. Git requires the owner to be the current user. Permission
  changes are accepted and dropped; the vault does not store ACLs.
- **File index** (Windows' inode number) is a hash of the case-folded path. Tools compare it (tar
  refuses to archive a file whose index matches the archive's), so it must be unique; it changes
  when an entry is renamed.
- **Timestamps** are the encrypted file's own NTFS times; setting them sets those.
- **Renames follow NTFS:** an open file can be renamed and its handle keeps working; a folder
  holding an open file cannot be renamed; rename-and-replace refuses folders and files that are
  open elsewhere.
- **Attributes:** every entry is reported "not content indexed" (see the threat model).

Not stored (yet): file attributes such as hidden, read-only or system; ACLs; alternate data streams;
reparse points and hard links.

**Crash safety.** Once a program has closed or flushed a file, its contents are on the disk, and
later changes never put them at risk:
- Before a chunk that is safely on disk is overwritten, its old encrypted bytes go into a journal
  (`journal/<header nonce>.flj`) that is flushed first. After a crash, a power cut or an unplugged
  drive, each chunk is taken from the file if it is intact there, else from the journal. Repairs
  happen when the vault is unlocked, or when the file is opened.
- The journal is emptied when the file is flushed: when a program asks for it, when the file is
  closed, and at least every 30 seconds while it is being changed.
- Growing a file claims the disk space first, and a failed write puts the old chunk back, so a full
  disk does not damage what was there.
- "Write a new file, then replace the old one" flushes the new file and replaces in one step.
- Not promised, as on NTFS: contents never flushed (a new file still being written), and the old
  contents of a file that a program emptied before rewriting it.

Journals hold only ciphertext, and their records are authenticated. Someone who can write to the
vault folder and kept an old journal could, at worst, cut a file short or put back older chunks;
older versions of whole files are already undetected (see the threat model). The vault format is
unchanged: versions without journals open the vault, but see a file whose change was interrupted
as damaged.

`crash_tests.rs` records every disk operation of random changes and replays each possible
interruption: killed (all operations up to a point), power cut (unflushed writes missing or torn at
4 KiB), interrupted repairs, and operations failing as on a full disk. `cargo test --release -p
vault-core --lib -- --ignored soak` runs many more cases. `cli_mount.rs` kills a real mounted
`flk` in the middle of writes. Real power cuts and pulled drives are tested by hand with
`flk-power-test` (`crates/power-test`, not shipped): it changes files on a mounted vault and logs
each change once it is flushed, then checks every logged change after the cut. See
[POWER-TESTS.md](POWER-TESTS.md) for how, and for the results. `cargo test -p power-test` runs it
with the drive's process killed instead. Real full disks have not been tried.

Measured on the development machine (NVMe, release build, Defender on):

| Workload | Plain NTFS | Mounted vault |
|---|---|---|
| Write / read 256 MB | 1,430 / 3,300 MB/s | 750 / 670 MB/s |
| Create 1,000 × 4 KB files | 0.35 s | 4.3 s (linear in count) |
| List 3,000 files | 0.03 s (1,000) | 0.23 s |
| 2,000 random 4 KB writes into a 256 MB file | 0.03 s | 0.6 s |

Crash safety costs time on writes (2026-12-21, same machine, before → after): writing a new 256 MB
file 0.63 → 0.87 s, rewriting it in place 0.56 → 1.25 s, creating 500 × 4 KB files 1.4 → 2.6 s,
1,000 random 4 KB writes 0.34 → 1.6 s. Reading is unchanged. The table above is from before.

Windows Defender scans every new random-looking file the first time it is opened (~8 ms on this
machine). The vault already avoids reopening files it just created. Excluding the **vault folder**
(not the mounted drive) from real-time scanning removes the rest of that cost; it is safe because
the ciphertext cannot be meaningfully scanned, and files are still scanned in plaintext when apps
open them on the mounted drive. This is a user choice; `flk` does not change Defender settings.

Tested with real tools on a mounted vault (`crates/flk-mount/tests/real_tools.rs`): robocopy
(multithreaded copy, byte-exact), git (commit, `gc --aggressive`, `fsck --full --strict`, checkout),
Windows tar and 7-Zip (archive, test, extract, byte-exact).

Application patterns (`crates/flk-mount/tests/app_patterns.rs`): Office-style safe save (write temp,
swap by renames, delete backup), delete-on-close temp files, renames under open handles,
memory-mapped writes, running an `.exe` from the drive, Explorer's copy engine
(`Shell.Application.CopyHere`), a 1,200-entry listing, volume label and sizes, owner check, and
damaged files (still listed; reading them fails and is logged).

Not yet tested: Microsoft Office itself (not installed on the development machine; its save
sequence is replayed above) and clicking through Explorer by hand.

The mount asks Windows to flush and purge its cache when the last handle to a file closes
(`FlushAndPurgeOnCleanup`). Without it, the cache manager kept files referenced after programs
closed them, so locking warned about files nobody had open; it also leaves less plaintext in the
system cache.

### Desktop app (`FileLocker.exe`)

One process, no console window, three parts:

- **UI thread** (Slint, Fluent style, follows Windows light/dark mode): the vault list, unlock,
  create wizard (ending on the recovery-key page: copy / save to file / "I saved it" before
  Finish), reset with recovery key, change password, settings, Move into vault, About. Windows
  hide when closed; the app keeps running in the tray.
- **Shell thread**: a hidden top-level window that owns the tray icon and menu and receives
  `WM_WTSSESSION_CHANGE` (Windows lock), `WM_POWERBROADCAST` (sleep), `WM_ENDSESSION` (sign-out),
  `WM_DEVICECHANGE` and a 5-second timer (vault folder gone, idle time), `WM_HOTKEY` (Ctrl+Alt+L)
  and `WM_COPYDATA` from later launches. A message-only window would miss the broadcasts.
- **Controller** (`app.rs`): the vault list, mounts, and every action, with errors as sentences.
  Slow work (unlock ≈ 1 s by design, create, copy) runs on worker threads.

Single instance: a named mutex; a second launch (double-clicked `Unlock vault.flkvault`,
"Move into vault…", which Explorer starts once per selected item) forwards its command line to
the running one and exits.

Locking without force first re-checks open files for up to two seconds: antivirus scanners and
the indexer open new files briefly, and those should not trigger a warning. If files stay open,
the warning names them and, through the Restart Manager, the programs holding them. Auto-lock
(sleep, Windows lock, idle, hotkey, sign-out, drive removed) never asks.

"Move into vault" copies through the unlocked drive, verifies each file byte for byte against
its original, and deletes an original only after its whole copy verified. Stopping or a failure
removes the unfinished copy and keeps the original. Items containing links are copied but kept.
Only what was copied is deleted: files changed or added during the move stay where they are.
Idle auto-lock waits while a move runs; every other lock trigger still applies.

An unlock takes about a second, during which Windows may be locked or the user may press Esc.
Locking everything raises a counter that the unlock checks before it adds its drive, so a vault
never opens behind the lock screen.

Exit is refused while a new vault's recovery key is unsaved (it is shown only once) or a move is
running. A copied recovery key is kept out of the clipboard history and cloud clipboard.

Settings and the vault list live in `%APPDATA%\File Locker\settings.json` (no secrets); the log in
`%LOCALAPPDATA%\File Locker\FileLocker.log`. A damaged settings file is kept as
`settings.damaged.json` instead of being overwritten. Every new vault gets an `Unlock vault.flkvault` file.

**Check** (`Vault::check_contents`, `flk check`) walks the vault without giving up at the first
error, decrypts every file, and reports damage by path, items whose names cannot be read (such as
a sync program's conflict copies), missing storage, and stored folders nothing leads to any more.
It restores `vault.json` from its spare copy, or the other way round.

**Backup** (`Vault::back_up`, `flk backup`) mirrors the encrypted files into a folder that is itself
a vault, marked by `backup.json`. Rules:
- The password is needed, because each file is authenticated before it goes into the backup.
- Files are compared by content, not by size and date, which programs can set. Copies are written
  under a temporary name, flushed, read back and compared (the read may come from Windows' cache).
- Nothing is removed from the backup if the vault has any problem, or if more than half of the
  backup (and over 20 files) would go.
- Only an empty folder or an earlier backup of the same vault is written to. A folder without
  `backup.json` could be a copy someone works in.
- The vault must be locked, so that nothing changes meanwhile. The app sees to that; `flk` cannot
  tell whether another process has the vault open.
- Interrupted backups stay usable and are completed by the next one.
- After a password change, an existing backup opens with the old password until it is updated.
- After the vault's keys were replaced, everything is copied next to the old files, then the backup's
  `vault.json` is switched, then the old files go. If the vault is damaged, the backup stays as it was.

**Automatic backups** (`App::release`). When the app locks a vault whose last backup folder still
holds `backup.json` (the drive is connected), it backs the vault up there without the password:
`MountedVault::unmount_keeping_vault` removes the drive but hands back the open `Vault`, whose keys
are dropped (zeroized) when the backup ends. Meanwhile the vault counts as busy, so it cannot be
unlocked or changed. Rules:
- Only locks the user asked for or that happen while the PC stays on: the Lock buttons, Lock all,
  the hotkey, Windows lock, idle, and Exit (which waits for it). Not sleep, sign-out or shutdown,
  where the keys must leave memory at once; those also stop a backup under way (`stop_backups`).
  Not a drive removal, nor the lock that comes before Check, Back up or Replace keys.
- Never a new place: only the folder of the last backup made by hand, so nothing is written to a
  drive the user did not choose. Read-only (restore) mounts are never backed up.
- The trade-off: the keys stay in memory for the length of the backup, with no drive mounted. The
  setting `auto_backup` (on by default) turns it off.

**Earlier versions** (`vault/versions.rs`). Before a backup overwrites or deletes a file, it moves it
to `versions/<UTC date and time>/` under the same relative path, with copies of the `dir.id` and
`name.flk` parts of the folders above it, and both `vault.json` copies. So each version is a sparse
vault that opens with the same keys and shows only what that backup replaced; `version.json` records
when and how much (`flk versions`). Rules:
- Versions are deleted after 90 days (`KEEP_DAYS`), and oldest first when the backup drive would
  otherwise lack room for the copy. The space needed is an estimate (changed and new files, plus a
  margin), not a guarantee.
- Each backup writes the vault's current `vault.json` into the versions made with the same keys, so
  after a password change they open with the new password. Versions made before the keys were
  replaced keep the old `vault.json` and need the old password until they expire; a key replacement
  starts the backup afresh and makes no version of the old tree.
- Restoring is read-only: `Vault::open_backup` opens a backup or version with `read_only` set, every
  change returns `Error::ReadOnly`, files open without journal repair, and a damaged `vault.json` is
  not repaired. The mounted drive is a read-only volume that also refuses opening for writing,
  creating and deleting (`STATUS_MEDIA_WRITE_PROTECTED`). The app mounts it under the backup folder's
  path, so *Lock all*, automatic locking and drive removal close it like a vault.
- `flk` commands other than `ls`, `export` and `mount --backup` still open a backup as an ordinary
  vault; that is how a backup is restored by copying it back.

**Testing the recovery key** (`Vault::check_recovery_key`, `flk test-recovery-key`, *Test recovery
key…* in the app) unwraps the master key from the recovery slot of `vault.json`, or of its spare copy,
exactly as unlocking with it would, and then drops it: nothing is unlocked, repaired or written. A key
whose checksum fails is reported as a typo. The app remembers when the key last worked (by a test or
a password reset) in its settings, and forgets it when the recovery key is replaced.

**Replacing keys** (`vault/rekey.rs`). `Vault::replace_recovery_key` rewraps the master key under a
new recovery key: enough for a lost key, not for a leaked one, because an old `vault.json` with the
old recovery key still gives the master key. `Vault::replace_keys` is for leaks. An old copy also
gives every file's own key, so rewrapping those would not help either: all contents and names are
encrypted again under a new master key, file keys, folder IDs, password and recovery key.
1. Refuse if anything in the vault is damaged, or if there is no room for a second copy.
2. List the old and new storage folders in `rekey.json`. The new tree goes into the same `d/`;
   its folders are named by a hash under the new key, so they do not clash with the old ones.
3. Write the new tree. Each file is flushed, read back, decrypted and compared with the original by
   hash. Then check that the new tree is complete and that the old one did not change meanwhile.
4. Replace `vault.json` in one step. This is the switch.
5. Save `vault.json.bak`, delete the old folders, clear the lists. This happens only if every folder
   and entry of the new tree is there, and is finished at the next unlock if interrupted.

Before step 4 the vault is as it was; leftovers are removed by the next attempt, not on unlocking,
because a sync program may bring `rekey.json` to another PC before the new `vault.json`. Names in
`rekey.json` are accepted only in the exact form of a storage folder, and a folder in use is never
deleted. `rekey.json` also remembers the earlier root folders, to recognise older backups.

Nothing else may have the vault open meanwhile. `in_use.rs` marks open vaults with named Windows
objects that all File Locker processes on the PC see. Other PCs are not seen; changes they make
before the switch are noticed and stop the replacement, later ones are not.

Not covered: old files may be recoverable from the disk after deletion, and from copies elsewhere.
They still need an old password or recovery key.

`tests/rekey.rs` copies the vault at every step, as if killed there, and opens each copy; stops at
every step; and does the same for backups. A real power cut or full disk has not been tried.

Installer (Inno Setup, `scripts\build-installer.ps1`): per-machine install, bundles the official
WinFsp 2.1 MSI (SHA-256 checked at build time) and runs it only if WinFsp is missing, registers
`.flkvault` and the "Move into vault…" verb for files and folders, optional start at sign-in,
asks the user to exit File Locker before upgrading or uninstalling (Setup sees its mutex; exiting
warns about open files and unsaved recovery keys), and leaves vaults and WinFsp in place on
uninstall.

An instance started with `FILE_LOCKER_DATA_DIR` has its own mutex and window class, so the GUI
tests run next to the user's File Locker without touching it.

GUI end-to-end tests (`scripts\gui-tests`) drive the real app through UI Automation: create a
vault through the wizard, unlock / wrong password / lock, the open-files warning, hand-over from
a second launch, settings and About, auto-lock on Windows lock, sleep, hotkey and folder removal,
Move into vault (unlocking on the way), the tray menu, check, back up, the automatic backup on
locking, replacing keys, Enter and Esc, and Exit.

### Damaged and hostile vaults

A vault may lie on a USB stick, a share or a synced folder that others can write to, or come from
someone else altogether. Whatever is in it, File Locker must not crash or hang, must never show
anything but real contents, and must touch nothing outside the vault. Beyond authentication:

- **Links.** File Locker never makes a symbolic link or junction in a vault, and follows none below
  the vault's or backup's own folder. Otherwise a planted one could make a delete, or a backup
  that removes extra files, reach the user's other files.
- **Folder loops** are refused (see Vault layout).
- **Names.** Names that Windows allows in no path (`C:x`, `a:b`, `a?`) cannot be created, are not
  shown on the drive, and cannot be exported; `dest\C:x` would mean a file on drive C. Device names
  and names ending in a dot or space cannot be exported either. An export leaves such items out, and
  those whose name differs from another's only by letter case, says which, and exports the rest;
  it never overwrites. *Check* lists names that the drive does not show.
- **Sizes.** `vault.json`, `dir.id` and `name.flk` are read only up to a small limit, and a file
  cannot be made longer than 2^60 bytes, so that sizes never overflow.
- **Password settings.** Whoever can write to `vault.json` can weaken the Argon2id settings. The
  password then stops working, which may lead the user to reset it with the recovery key. The
  settings are therefore not trusted after a recovery key: a new password gets at least the defaults.
- **Damaged key slot.** One bad byte can disable the recovery key without anyone noticing. The
  spare copy of `vault.json` is therefore tried when the first does not open (except while keys are
  being replaced, when it may hold the old ones). While the two differ, unlocking warns, *Check*
  reports it, and a backup keeps its own copy. Replacing the keys puts it right.
- **Impossible settings.** A `vault.json` with key-derivation settings out of range, or without
  exactly one entry per key, counts as damaged, so the spare is used. Memory times passes is limited
  to 16 GiB, twice the most that File Locker chooses, so that unlocking cannot take minutes.

`vault/hostile_tests.rs` tries each of these, and then random damage: bit flips, cuts, insertions,
mixed-up blocks, lost, doubled and moved files and folders, swapped folder IDs, and nonsense in the
JSON files and in typed recovery keys, on whole vaults, interrupted files and parsers. After changing
how anything is read from disk, run the long version:

```
cargo test --release -p vault-core --lib -- --ignored fuzz_
```

`FUZZ_SECONDS` limits each of the three tests by time and `FUZZ_FROM` sets the first seed; a failure
names its seed.

## Open decisions

1. **Vault-format compatibility with Cryptomator.** The current format is our own (`.flk`), though
   structurally similar. Matching Cryptomator exactly would let users open vaults with an existing
   audited tool, at the cost of its KDF choice and recovery-key format.
2. **WinFsp licensing before distributing.** WinFsp is GPLv3 with a FLOSS exception: File Locker
   may bundle and use it if File Locker itself is released under an approved open-source licence;
   a closed-source release needs a commercial WinFsp licence. The repository has no licence yet.
   (Decided: the installer bundles WinFsp, installing it only when missing.)
3. **Attributes.** Store hidden / read-only / system attributes (e.g. in the file header or a
   sidecar), or keep reporting every file as a plain archive file.

## Milestones

1. **Core + CLI** ✅ (2026-10-18): vault format, key slots, file and name crypto, `create / import
   [--replace] / export / ls / rm / mv / passwd / recover`, long-name shortening, KDF calibration
   (~1 s unlock), page-locked zeroized keys, format frozen by known-answer vectors and a committed
   fixture vault. 40 tests: round-trip, tamper, at-rest leak, recovery, long names, interrupted
   writes, lost empty folders, remove/rename/replace, memory locking.
2. **Mount** ✅ (2026-10-18): WinFsp file system over the core (`flk-mount`), `flk mount` with
   Ctrl+C to lock, random-access `VaultFile`, case-insensitive lookup with a per-folder index,
   shared handles, rename-and-replace, delete-on-close. Audited 2026-10-19 against every claim
   above. 53 tests in all, including a randomized model test of `VaultFile`, a live mount driven
   through `std::fs`, real tools (robocopy, git, tar, 7-Zip), application patterns (safe save,
   memory maps, running programs, Explorer's copy engine, damaged files) and an end-to-end CLI test
   that locks with Ctrl+Break. Open items: Office and Explorer by hand, attributes (see Open
   decisions), per-file overhead of ~4 ms.
3. **Desktop app** ✅ (2026-11-10): `FileLocker.exe` (tray, windows, auto-lock on sleep / Windows
   lock / idle / hotkey / sign-out / drive removal, open-file warnings naming programs, Move into
   vault, double-click to unlock, single instance) and an Inno Setup installer bundling WinFsp.
   9 app unit tests plus two GUI end-to-end suites. Not yet done: running the installer on a clean
   machine (the development machine's permission policy blocked installing), code signing (so
   Windows SmartScreen will warn on first run), a Windows 11 top-level context-menu entry (needs a
   packaged shell extension; the classic entry is under "Show more options").
4. **Hardening:** crash-safe changes with a journal ✅ (2026-12-21); check and verified backups ✅
   (2026-12-21); replacing the master key and recovery key ✅ (2026-12-21); tests with damaged and hostile
   vaults ✅ (2026-12-21); earlier versions in backups and read-only restore ✅ (2026-12-24); testing the recovery key ✅
   (2026-12-24); still to
   do: external review of the crypto design before any 1.0 (specification and self-review ✅
   2026-12-24, see CRYPTO.md), and real power-cut and pulled-USB tests (tool ready).
