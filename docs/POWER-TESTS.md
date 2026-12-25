# Power-cut and pulled-drive tests

File Locker promises (see *Crash safety* in [DESIGN.md](DESIGN.md)) that once a program has
flushed or closed a file, its contents survive a crash, a power cut or an unplugged drive, and
that later changes never put them at risk. The automated tests check this by simulating
interruptions, and by killing processes. A real power cut also takes away what Windows and the
disk still held in their caches; only a real one shows what is really on the disk. These tests
are done by hand.

`flk-power-test` keeps changing files on an unlocked vault's drive, the way programs do: writing
in the middle of files, appending, cutting files short, saving by replacing, deleting, creating
folders, and long names. It logs each change only after Windows has confirmed that it is saved,
and flushes the log each time. After the cut, it opens the vault as an unlock would (which repairs
changes that were cut short), checks every file in it, and compares each file with the log.

## Preparation

1. Build the tool: `cargo build --release -p power-test`. It is
   `target\release\flk-power-test.exe`; copy it anywhere. It is not part of the installed app.
2. In File Locker, create a vault **only for this test**, not one with your files. A power cut
   can, rarely, damage other files that Windows is writing at that moment, as with any power cut:
   save your work and close other programs first.
3. The log must be on another drive than the one being unplugged. For power cuts it can be on
   `C:` (the log is flushed after the change, so it never claims more than the disk has).

## Power cut

1. Unlock the test vault (say, as `V:`).
2. `flk-power-test run V:\ --log C:\power-test-logs`
3. Wait at least half a minute, then cut the power: switch the PC off at the wall, or hold the
   power button for 10 seconds. A normal shutdown or *Restart* does not count.
4. Start the PC. **Do not unlock the vault**; the check does that itself. Quit File Locker if it
   is unlocked anyway.
5. `flk-power-test verify --vault "D:\Vaults\Power test" --log C:\power-test-logs`
   (the vault's folder, not its drive), and enter the vault's password.
6. Repeat, ten times or more, cutting at different moments. Each run is checked once; the
   result is kept next to its log (`.passed` or `.failed`).

## Pulled USB drive

1. Create the test vault on the USB stick, and unlock it.
2. `flk-power-test run V:\ --log C:\power-test-logs`
3. After half a minute or more, pull the stick out, without *Eject*. File Locker locks the vault
   and the run stops with an error.
4. Plug it in again (the drive letter may change), then run `flk-power-test verify --vault
   "E:\Power test" --log C:\power-test-logs`.
5. Repeat, and try sticks formatted as **exFAT**, **FAT32** and **NTFS**: exFAT and FAT32 keep no
   journal of their own, so they are where a problem is most likely to show.

For comparison, the same test can run on the plain stick, without a vault:
`flk-power-test run E:\ --log C:\power-test-logs`, then after re-plugging
`flk-power-test verify --plain E:\ --log C:\power-test-logs`. Windows itself makes no promise
about a stick pulled with write caching on (*Better performance* in the drive's properties);
the default is *Quick removal*.

## Reading the result

- **PASSED**: every change that was confirmed is there, and nothing is damaged.
- **note** lines are allowed and expected:
  - the change under way when the power went was saved fully, partly or not at all;
  - a file saved by replacing shows an earlier version, or is missing because its first save was
    not on the disk yet. Windows does not promise that a rename is on the disk when it returns,
    for plain folders either.
- **BROKEN** lines mean a promise was broken: a confirmed change is missing, or a file is damaged
  or holds data that was never written. Keep the vault folder and the log folder as they are,
  and report them with the `.failed` file.

## Results so far

| Date | Kind | Drive | Runs | Result |
|---|---|---|---|---|
| 2026-12-24 | process serving the drive killed (`cargo test -p power-test`) | NVMe, NTFS | 25 + 3 | passed |
| | real power cut | | | not done yet |
| | pulled USB stick, exFAT | | | not done yet |
| | pulled USB stick, FAT32 | | | not done yet |
| | pulled USB stick, NTFS | | | not done yet |
