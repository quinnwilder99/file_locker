# File Locker

Encrypted folder vaults for Windows. A vault is an ordinary folder whose files are always
encrypted on disk. Unlock it with your password and it opens as a drive in Explorer, like a
USB stick; lock it and the drive disappears. Works on Windows 10 and 11, including Home
editions, which do not have BitLocker.

## Install

Run `FileLocker-Setup-0.2.0.exe` and approve the administrator prompt. Setup:

- installs File Locker and adds it to the Start menu;
- installs [WinFsp](https://winfsp.dev) if it is missing (it lets vaults appear as drives);
- adds "Unlock vault" for vault files and "Move into vault…" to Explorer's right-click menu;
- optionally starts File Locker when you sign in (you can change this later in Settings).

To update, run the new setup file. If File Locker is running, right-click its tray icon and choose
*Exit* first. Your vaults, settings and passwords stay as they are.

File Locker then lives in the notification area (the tray, next to the clock). The icon is
blue while every vault is locked and green while any vault is unlocked.

## Everyday use

**Create a vault.** Open File Locker, choose *Create a vault*, give it a name, a location and a
password. File Locker then shows your **recovery key**. Copy it or save it to a file, keep it
somewhere safe away from the computer, tick *I saved my recovery key*, and press *Finish*.

**Unlock.** Any of these works:
- *Unlock* next to the vault in File Locker's window;
- the tray icon's menu;
- double-click **Unlock vault** inside the vault's folder.

Enter your password: the vault opens as a drive (such as `Z:`) in Explorer. Use it like any
other drive: open, edit and save files with any program.

**Lock.** *Lock* in the window or the tray menu, *Lock all*, or press **Ctrl+Alt+L**. If files
on the drive are still open, File Locker tells you which ones (and which programs have them)
and asks before locking.

**Automatic locking** (Settings): when the PC sleeps or hibernates, when Windows is locked
(Win+L), after a chosen idle time, with Ctrl+Alt+L, when you sign out, and when the drive
holding the vault is unplugged. File Locker shows a notification when it locks something.

**Move files into a vault.** Right-click files or folders in Explorer and choose
*Move into vault…* (on Windows 11, it is under *Show more options*). File Locker copies them
into the vault, checks every copy against the original, and only then deletes the originals.
Files that change during the move are kept.

**Forgot your password?** Choose *Unlock*, then *Forgot password?*, enter your recovery key
and a new password.

**Test your recovery key:** *•••*, then *Test recovery key…*, and type it in from where you keep it.
This tells you whether it opens the vault, without changing anything, so a lost or mistyped key is
found while you still know your password. Do it after creating a vault or getting a new key, and
now and then. The window shows when the key last worked.

**Back up a vault:** *•••* next to the vault, then *Back up vault…*, and choose a place on another
drive. The backup is encrypted like the vault and is itself a vault: to restore, copy its folder
back and add it with *Add existing…*, or unlock it and copy out what you need. Backing up again to
the same place copies only what changed. Files are checked before they go into the backup, so a
damaged file never replaces a good copy. Do not work inside a backup: the next one overwrites it.
File Locker shows when each vault was last backed up, and reminds you after a month.

**Automatic backups:** after the first backup, File Locker backs a vault up again each time you lock
it, to the same folder, whenever that drive is connected: no password is asked, because the vault was
just open. A notification says when it is done or if it failed. While it runs the vault shows
*Backing up…* and cannot be unlocked. This also happens when the vault locks because Windows was
locked or the PC was idle, but not when the PC goes to sleep or shuts down: then the keys must leave
memory at once, and a backup under way stops (the next one completes it). *Exit* waits for a backup
under way. Turn it off in Settings.

A backup follows the vault, but what it would overwrite or delete is not lost: each backup keeps
those files as an *earlier version*, for 90 days (sooner if the backup drive runs out of space).

**Get files back from a backup:** *•••*, then *Restore from backup…*. Choose the backup folder and
enter the vault's password. The list shows the latest backup and each earlier version; *Open* shows
it as a read-only drive, from which you copy what you need back into the vault. Nothing in the backup
can be changed this way. It closes with *Close*, *Lock all*, or when the vault locks automatically.
If you changed the password since, an older backup or version needs the password you had then.

**Check a vault:** *•••*, then *Check vault…* reads every file and lists any that are damaged. Do it
now and then, and after a crash or disk trouble.

**Replace the keys:** *•••*, then *Replace keys…*.
- *You lost the recovery key:* enter your password to get a new one. The old one stops working.
- *Someone may know your password or recovery key:* tick that box and choose a new password.
  Changing the password alone is not enough then, because whoever has an old copy of the vault could
  still work out how to read the new one. This encrypts everything again, which took 26 seconds for
  1 GB on the development PC, and needs free space for a second copy meanwhile. The vault stays as it
  was until the new copy is complete and checked, so it can be interrupted at any time.

Copies made earlier still open with the old password and recovery key: back up again afterwards, and
delete old copies you do not need, including versions kept by a cloud service. If the vault is in a
synced folder, lock it on your other PCs first and let syncing finish before and after.

**Change the password:** *•••* next to the vault, then *Change password…*. Your files are not
re-encrypted and the recovery key stays the same.

**Use a vault on another PC or a USB stick.** Copy or move the whole vault folder, install
File Locker there, and double-click *Unlock vault* in it (or use *Add existing…*).

## What is protected

- Files in a vault are encrypted with AES-256 (file contents and names). Someone with the vault
  folder, a stolen laptop or USB stick, or another operating system cannot read them. Changes to a
  file are detected when it is read, except putting back an older copy of the whole file. They can
  see how many files there are, their sizes and dates, and how long their names are.
- Your password is never stored. Unlocking takes about a second on purpose, which makes
  guessing passwords slow.
- Files you have saved survive a crash, a power cut or a full disk while they are being changed:
  File Locker repairs interrupted changes the next time you unlock the vault. This does not
  replace a backup, which you still need against a failing disk or a lost PC.
- While a vault is unlocked, anything running on the PC can read its drive, the same as with
  BitLocker. Lock it when you step away (or let File Locker do it automatically).
- Windows and apps can keep their own copies of things you open while a vault is unlocked:
  thumbnails, recent-file lists, autosaves. Those live outside the vault. On Windows Home the
  system drive is usually not encrypted, so be mindful of what you open.
- Moving files into a vault deletes the originals, but deleted files can sometimes be recovered
  from the disk with special tools, especially on SSDs. Create sensitive files inside the vault
  when you can.

## Uninstall

Settings > Apps > File Locker > Uninstall. Your vault folders and their files are not touched.
WinFsp stays installed (other programs may use it) and can be removed separately.

## Troubleshooting

- **"WinFsp is not installed"**: run the File Locker setup again.
- **Copying many small files is slower than on a normal drive.** Windows Defender scans each
  new encrypted file. Excluding the *vault folder* (not the unlocked drive) from real-time
  scanning makes it faster, and is safe: files are still scanned when programs open them on the
  unlocked drive. Windows Security > Virus & threat protection > Manage settings > Exclusions.
- **"Files are still open" right after saving**: Windows sometimes needs a moment to finish
  with a file. Wait a few seconds and lock again.
- **Your vault list is empty after a crash**: if the settings file was damaged, File Locker keeps
  it as `%APPDATA%\File Locker\settings.damaged.json`. Your vaults are not affected; add them
  back with *Add existing…*.
- A log is kept in `%LOCALAPPDATA%\File Locker\FileLocker.log` (no passwords or file
  contents are ever written to it).

## Command line

`flk.exe` (installed next to File Locker) does everything without a window: `create`,
`import`, `export`, `ls`, `rm`, `mv`, `check`, `backup`, `versions`, `passwd`,
`recover`, `test-recovery-key`, `new-recovery-key`, `replace-keys` and `mount`. `ls`, `export` and `mount` with `--backup`
open a backup or an earlier version read-only. Run `flk --help`.

## For developers

Rust workspace; see [docs/DESIGN.md](docs/DESIGN.md) for the design and threat model, and
[docs/CRYPTO.md](docs/CRYPTO.md) for the cryptography, written for reviewers.

```
crates/vault-core   vault format, keys, encryption (no Windows-specific code)
crates/flk-mount    WinFsp file system over vault-core
crates/flk          command-line tool
crates/flk-app      FileLocker.exe: tray app and windows (Slint)
crates/power-test   real power-cut and pulled-drive tests, done by hand (docs/POWER-TESTS.md)
installer/          Inno Setup script
scripts/            installer build, GUI end-to-end tests
```

Requirements: Rust (MSVC toolchain), Visual Studio Build Tools (C++), WinFsp 2.1 with its
Developer feature, LLVM (for the WinFsp bindings), and Inno Setup 6 for the installer.

```
cargo test --workspace                                   # unit, format and mount tests
powershell -File scripts\gui-tests\gui-e2e.ps1           # create / unlock / lock in the GUI
powershell -File scripts\gui-tests\gui-e2e2.ps1          # auto-lock, move into vault, tray
powershell -File scripts\build-installer.ps1             # dist\FileLocker-Setup-<ver>.exe
```

The GUI tests drive the real app through UI Automation, using a separate settings folder
under `%TEMP%` and never touching a File Locker you have running; they briefly show windows on
screen and use the mouse for the tray menu.
