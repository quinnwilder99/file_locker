# File Locker — cryptography specification and review notes

For an independent reviewer of File Locker's cryptography. It states what the code does, what it
claims, and where to look. [DESIGN.md](DESIGN.md) has the wider design; where the two differ, the
code is the reference and this document is wrong. Please report that too.

Status: format v1, frozen (`tests/format_v1.rs` keeps the first vaults opening). Version 0.3.0. Not yet
reviewed by anyone outside the project.

## 1. What it is

File Locker keeps a folder of files encrypted at rest on Windows, and mounts it as a drive while
unlocked (WinFsp, user mode). Each file is encrypted on its own (Cryptomator's model, not a
container): a vault is an ordinary folder of encrypted files with encrypted names, so it can live
on a USB stick or in a synced folder.

Written in Rust. All primitives come from the RustCrypto crates. No primitive is implemented in
the project.

## 2. Threat model

**Protects** the confidentiality of file contents and names, and the integrity of each file and
of each name in its folder, against someone who has the vault folder while it is locked: a
stolen laptop or USB stick, a cloud copy, another operating system.

**Detects** changes to an encrypted file (modified, cut short, extended, chunks reordered or
taken from another file), a name altered or moved to another folder, and damaged key slots.

**Does not protect against**, by design:
- Anything running on the PC while the vault is unlocked, keyloggers, and copies that Windows or
  programs make outside the vault (thumbnails, recent files, temp files, the pagefile).
- **Rollback and swapping of whole files**: an older copy of an encrypted file, or two encrypted
  files exchanged, pass as genuine. Contents are not bound to the name or the folder, so a rename
  rewrites only the name. Folders can be swapped the same way, through their `dir.id`.
- **Metadata**: the number of files and folders and which folder each is in; each file's exact
  size (§5.3); each name's exact length in UTF-8 bytes (§5.4); file dates, which are kept as the
  dates of the encrypted files; and which files change when.
- Old copies of `vault.json`: after a password change, a copy taken earlier still opens with the
  old password. "Replace keys" re-encrypts everything for that case (§7).

## 3. Primitives and libraries

| Use | Primitive | Crate (version in `Cargo.lock`) |
|---|---|---|
| Password → key | Argon2id, v0x13 | `argon2` 0.6.0, features `zeroize`, `parallel` |
| Key derivation | HKDF-SHA-256 | `hkdf` 0.13.0, `sha2` 0.11.1 |
| Key wrapping, contents, journal | AES-256-GCM, 96-bit nonces, 128-bit tags | `aes-gcm` 0.11.1 (`aes` 0.9.3, `ghash` 0.6.0, `ctutils` 0.4.9) |
| Names | AES-SIV (RFC 5297), 512-bit key | `aes-siv` 0.8.0 (`cmac` 0.8.0) |
| Folder storage paths | HMAC-SHA-256 | `hmac` 0.13.0 |
| Randomness | OS CSPRNG (`ProcessPrng` on Windows) | `getrandom` 0.4.3 |
| Erasing | `zeroize` 1.9.1 | |

## 4. Keys

```
password ──Argon2id(salt₁, m, t, p)──► KEK₁ ─┐
recovery key (256 bits) ──HKDF(salt₂)──► KEK₂ ─┼─ AES-256-GCM unwrap ─► master key (512 bits, random)
                                              ┘
master key ──HKDF-SHA-256(salt = "file_locker vault v1")──┬─ info "content"  → content key (256)
                                                           ├─ info "names"    → names key (512, AES-SIV)
                                                           └─ info "dir-hash" → folder key (256, HMAC)
content key ──AES-256-GCM──► per-file key (256 bits, random, one per file)
```

### 4.1 `vault.json`

JSON, unknown fields refused. A copy, `vault.json.bak`, is written first on every change; either
may be used if the other is damaged.

```json
{ "format": "file_locker-vault", "version": 1,
  "kdf": { "memory_kib": 262144, "iterations": 19, "parallelism": 4 },
  "slots": [ { "kind": "password", "salt": "<b64>", "nonce": "<b64>", "wrapped_key": "<b64>" },
             { "kind": "recovery", "salt": "<b64>", "nonce": "<b64>", "wrapped_key": "<b64>" } ] }
```

Exactly one slot of each kind. Base64 is standard with padding.

- **Password slot.** KEK = Argon2id(password as UTF-8 bytes, as typed, not normalised; salt = 16
  random bytes; m, t, p from `kdf`; no secret, no associated data; 32-byte output).
  `wrapped_key` = AES-256-GCM(KEK, nonce = 12 random bytes, plaintext = master key, AAD =
  `file_locker/slot/v1/password/argon2id/{m}/{t}/{p}` in ASCII, decimal), 64 + 16 bytes. Binding
  the parameters means that weakening them in `vault.json` makes the slot fail instead of making
  guessing cheaper.
- **Recovery slot.** KEK = HKDF-SHA-256(salt = 16 random bytes, IKM = the 32-byte recovery key,
  info = `file_locker recovery slot v1`, 32 bytes). AAD = `file_locker/slot/v1/recovery`.
- New salt and nonce on every rewrap. Changing the password rewraps only the password slot.
- **Parameters.** New vaults: m = 256 MiB, p = 4, and t raised from 3 until one derivation takes
  about 1 s on that PC, lanes computed in parallel (at most 32 passes). Changing the password
  calibrates again, never lowering t. Accepted when opening: 1 ≤ p ≤ 16, 1 ≤ t ≤ 64,
  8p KiB ≤ m ≤ 4 GiB, and m·t ≤ 16 GiB (256 MiB × 64 passes), so a crafted file cannot demand
  minutes or gigabytes. When
  the recovery key resets the password, parameters below the defaults are replaced by the
  defaults (someone may have weakened them so that the user resets the password).

### 4.2 Recovery key

32 random bytes. Shown as Crockford base32 (`0-9 A-Z` without I, L, O, U; MSB first; 4 zero padding
bits), 52 characters, then 4 check characters = the first 4 Crockford characters of
SHA-256(key)[0..3], in 14 groups of 4 joined by `-`. Parsing ignores case, spaces and dashes, maps
O→0 and I/L→1, and requires zero padding bits and a matching checksum. The checksum only catches
typos.

## 5. Formats

### 5.1 Folders and storage paths

Each folder has an ID: `""` for the root, else 16 random bytes as 32 lowercase hex characters.
Its entries are stored in `d/<c[0..2]>/<c[2..32]>/`, where c = Crockford(HMAC-SHA-256(folder key,
ID as UTF-8)[0..20]). A subfolder's ID is kept in clear in `dir.id` inside its entry.

### 5.2 Entries

In the parent's storage folder, an entry whose encrypted name n (§5.4) is at most 220 characters is
stored as `n` itself: a file, or for a folder a directory holding `dir.id`. Longer names are stored
as a directory `Crockford(SHA-256(n)[0..20]).flks` holding `name.flk` (n in ASCII) and either
`contents.flk` or `dir.id`. Anything else (such as the `.<random>.tmp` files of unfinished writes)
is skipped, as is an entry without its `dir.id` or `name.flk`.

### 5.3 File contents

```
header = "FLKF" | 0x01 | N (12) | AES-256-GCM(content key, nonce N, per-file key, AAD "FLKF" 0x01)   65 bytes
chunk  = nonce (12) | AES-256-GCM(per-file key, nonce, plaintext, AAD = N | index (u64 BE) | last (u8))
```

- N is random for each file and doubles as the file's identity in every chunk's AAD and in the
  name of its journal.
- Chunks hold 65,536 bytes of plaintext. The last chunk is always shorter, possibly empty, and is
  the only one with `last` = 1. An empty file is the header plus one empty chunk (93 bytes).
- Every chunk write, including a rewrite in place, takes a fresh random nonce.
- Plaintext size = (size − 65) − 28 × chunk count: exact sizes are public.
- A whole-file reader must check that nothing follows the last chunk.

### 5.4 Names

n = base64url without padding of AES-SIV(names key, AD = [folder ID as UTF-8], plaintext = name
in UTF-8), then `.flk`. RFC 5297 with K1 (first 32 bytes) for S2V and K2 for CTR, and V
prepended. Deterministic, so a name can be found without listing the folder. The folder ID as AD
binds each name to its folder. Decrypted names are refused if empty, `.` or `..`, if they contain
`/`, `\` or NUL, or if they are over 255 UTF-16 units. New names with characters Windows forbids
are refused, and on export also device names such as `CON` and trailing dots or spaces.

### 5.5 Journal (crash safety)

`journal/<hex N>.flj` holds the old ciphertext of chunks that are about to be overwritten, until the
file is flushed. Records are authenticated with the per-file key as AES-GCM with an empty message
(a GMAC), random nonce, AAD = `file_locker/journal/v1/` | N | epoch (16 random bytes, new each time
the journal is reused) | len(kind) (u8) | kind | payload. The kinds are `base` (the length at the
last flush), `lengths` (old and new length of a pending change) and the chunk index (u64 BE) for a
saved chunk, whose payload is the old chunk. Recovery reads records only while they authenticate,
and only for the current epoch. The AAD is always longer than a chunk's 21 bytes, so neither
passes for the other.

## 6. Nonces and limits

All GCM nonces are random 96-bit values.
- Content key: one nonce per file ever created (the header). Collision chance after 2³² files ≈
  2⁻³³.
- Per-file key: one nonce per chunk write plus one per journal record. 2³² of them, the usual
  bound, means rewriting 256 TiB into one file.
- KEKs: one wrap each, since each rewrap uses a new salt.

## 7. Replacing keys

`Vault::replace_keys` (`vault/rekey.rs`) makes a new master key, new recovery key, new password
slot, new folder IDs, and encrypts every file again with new per-file keys, writing the new tree
next to the old one. Only after every new file has been read back and compared does it switch
`vault.json` and delete the old tree. This is the answer to a leaked password, recovery key or
`vault.json`: an old copy of `vault.json` with the old password then opens nothing current.
`replace_recovery_key` only rewraps the recovery slot, which helps against a lost key but not a
leaked one.

## 8. Keys in memory

- The master key, subkeys, KEKs, per-file keys and the recovery key are `SecretBytes`: one
  `VirtualLock`ed page each, zeroized before it is freed. The crypto crates' `zeroize` features
  wipe their key schedules and Argon2's memory on drop.
- **Not page-locked:** the expanded AES key schedules inside cipher objects. For the content and
  names keys these live only during one operation. For each open file, its key schedule lives as
  long as the file is open. Copies made on the stack while a cipher is set up are not wiped. A
  pagefile on an unencrypted system drive could therefore hold a key schedule of a file that was
  open, which yields that file's key (not the vault's).
- Passwords are wiped in the core and the app's own code, but pass through the UI toolkit's
  strings, which are not.
- By default the app locks every vault before the PC sleeps or hibernates, so keys are not
  written to the hibernation file. Users can turn that off.

## 9. Code map

Most of the cryptography is in about 2,500 lines of `crates/vault-core/src`:

| File | What |
|---|---|
| `keys.rs` | Argon2id, HKDF subkeys, slot wrap and unwrap, recovery key text |
| `config.rs` | `vault.json`, slot AAD, choosing between the two copies |
| `content.rs` | file header, chunk sealing, random-access writes |
| `names.rs` | AES-SIV names, long names, storage paths |
| `journal.rs` | journal records and recovery |
| `secret.rs` | locked, zeroized key memory |
| `encoding.rs` | Crockford base32 |
| `vault.rs` | slots on create, password change, folder IDs, path resolution |
| `vault/rekey.rs` | replacing keys |

## 10. Evidence

- **Known-answer vectors** (`src/format_vectors.rs`) for subkeys, storage paths, names, KEKs and
  recovery text, and a committed format-v1 vault (`tests/fixtures/v1`) that every version must
  open (`tests/format_v1.rs`).
- **Independent implementation.** `scripts/crypto-check/decrypt_vault.py` was written from this
  document with only Python's standard library: AES, GCM, CMAC, SIV and Argon2id in plain Python;
  BLAKE2b, SHA-256, HMAC and HKDF from `hashlib`. It decrypts the fixture vault with the password
  and with the recovery key, and every file matches byte for byte. It also decrypts a vault made
  with 4 lanes and 3 passes. (2026-12-24)
- **Hostile input**: `src/vault/hostile_tests.rs` (planted links, crafted names, absurd sizes and
  parameters, damaged JSON), plus fuzzing of headers, names, `vault.json`, journals and recovery
  keys (`cargo test --release -p vault-core --lib -- --ignored`).
- **Dependency advisories**: `cargo audit` (RustSec database), 2026-12-24. Five advisories were
  fixed by updating within the same versions:
  - `ctutils` 0.4.3 → 0.4.9: non-constant-time comparisons, used by `aes-gcm` to check tags.
  - `serde_json` 1.0.154 → 1.0.157: three advisories, including a stack overflow on untrusted
    input. It reads `vault.json`.
  - `url` 2.5.8 → 2.5.9: used only by the UI toolkit.
  - Withdrawn (yanked) versions of `serde` and two other crates were replaced as well.

  None remain. Eight crates are flagged as unmaintained, none of them used by `vault-core`: they
  come through the UI toolkit or WinFsp's build-time macros, or are not built on Windows. Run
  `cargo audit` again before each release.
- **Crash safety**: `src/crash_tests.rs` replays every interruption of recorded disk operations;
  `crates/power-test` for real power cuts.

## 11. Questions for the reviewer

1. Is anything in §5 weaker than it looks? In particular: the per-file key wrap under the content
   key with the file's identity as its nonce, and the journal's GMAC records under the same
   per-file key as the chunks.
2. Is leaving rollback and whole-file swapping undetected (§2) acceptable for the stated use, or
   is there a cheap way to bind contents to their place?
3. Are the Argon2id parameters and their bounds (§4.1) sound, including calibrating with parallel
   lanes and the 32-pass cap?
4. Is the recovery slot (HKDF of a 256-bit key, no stretching) sound?
5. Does the fallback to the spare `vault.json` (§4.1) open any downgrade or confusion path?
6. Key memory (§8): is the remaining exposure acceptable, or should cipher objects live in
   locked memory too?
7. Should passwords be Unicode-normalised before Argon2id (§4.1)? Doing it now would need a
   fallback for vaults made before.

## 12. Review log

| Date | By | Result |
|---|---|---|
| 2026-12-24 | Project (self-review with Claude, not independent) | No weakness found in the formats. Argon2 lanes now computed in parallel, and calibration redone on password change, about 3× more work per guess at the same unlock time. Documentation corrected: exact sizes, name lengths and dates are visible; key schedules are not page-locked. |
| 2026-12-24 | Project, `cargo audit` | 5 advisories in dependencies fixed by updating (§10); 0 left. |
| | Independent reviewer | not yet |
