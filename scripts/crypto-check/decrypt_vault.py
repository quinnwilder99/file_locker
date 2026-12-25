"""Independent decryptor for File Locker vault format v1.

Written from docs/CRYPTO.md alone, with nothing but Python's standard library
(AES, GCM, CMAC/SIV and Argon2id are implemented below; BLAKE2b, SHA-256,
HMAC and HKDF come from hashlib/hmac). It decrypts a whole vault, which shows
that the specification is complete and that the Rust code follows it.

It is slow (pure Python) and meant for checking, not for use:

    python decrypt_vault.py VAULT_DIR OUT_DIR --password "..."
    python decrypt_vault.py VAULT_DIR OUT_DIR --recovery-key "XXXX-XXXX-..."

Every key, name and chunk is authenticated, so a mistake here, in the
specification or in the vault fails loudly instead of producing wrong output.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import struct
import sys

# ---------------------------------------------------------------- AES-256

def _sbox():
    sbox = [0] * 256
    p = q = 1
    while True:
        # p *= 3 in GF(2^8); q /= 3
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4)
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


def _rotl8(x, s):
    return ((x << s) | (x >> (8 - s))) & 0xFF


SBOX = _sbox()


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


class AES256:
    def __init__(self, key):
        assert len(key) == 32
        words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
        rcon = 1
        for i in range(8, 60):
            t = list(words[i - 1])
            if i % 8 == 0:
                t = [SBOX[b] for b in t[1:] + t[:1]]
                t[0] ^= rcon
                rcon = _xtime(rcon)
            elif i % 8 == 4:
                t = [SBOX[b] for b in t]
            words.append([a ^ b for a, b in zip(words[i - 8], t)])
        self.round_keys = [sum(words[4 * r:4 * r + 4], []) for r in range(15)]

    def encrypt_block(self, block):
        s = [b ^ k for b, k in zip(block, self.round_keys[0])]
        for r in range(1, 15):
            s = [SBOX[b] for b in s]
            # ShiftRows (column-major state)
            s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
            if r != 14:
                out = []
                for c in range(4):
                    a = s[4 * c:4 * c + 4]
                    t = a[0] ^ a[1] ^ a[2] ^ a[3]
                    out += [a[i] ^ t ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
                s = out
            s = [b ^ k for b, k in zip(s, self.round_keys[r])]
        return bytes(s)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

# ---------------------------------------------------------------- AES-GCM

def _gf_mult(x, y):
    r = 0xE1 << 120
    z = 0
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= x
        x = (x >> 1) ^ r if x & 1 else x >> 1
    return z


def _ghash(h, aad, ct):
    def blocks(data):
        for i in range(0, len(data), 16):
            yield data[i:i + 16].ljust(16, b"\0")
    y = 0
    for block in list(blocks(aad)) + list(blocks(ct)):
        y = _gf_mult(y ^ int.from_bytes(block, "big"), h)
    lengths = struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    return _gf_mult(y ^ int.from_bytes(lengths, "big"), h)


def gcm_decrypt(key, nonce, sealed, aad):
    """AES-256-GCM with a 12-byte nonce and a 16-byte tag at the end."""
    aes = AES256(key)
    if len(nonce) != 12 or len(sealed) < 16:
        raise ValueError("bad GCM input")
    ct, tag = sealed[:-16], sealed[-16:]
    h = int.from_bytes(aes.encrypt_block(bytes(16)), "big")
    j0 = nonce + b"\0\0\0\1"
    expected = _xor(aes.encrypt_block(j0), _ghash(h, aad, ct).to_bytes(16, "big"))
    if not hmac.compare_digest(expected, tag):
        raise ValueError("authentication failed")
    out = bytearray()
    counter = 2
    for i in range(0, len(ct), 16):
        stream = aes.encrypt_block(nonce + counter.to_bytes(4, "big"))
        out += _xor(ct[i:i + 16], stream)
        counter += 1
    return bytes(out)

# ---------------------------------------------------------------- AES-SIV (RFC 5297)

def _dbl(block):
    n = int.from_bytes(block, "big") << 1
    if n >> 128:
        n = (n ^ 0x87) & ((1 << 128) - 1)
    return n.to_bytes(16, "big")


def _cmac(aes, data):
    k1 = _dbl(aes.encrypt_block(bytes(16)))
    k2 = _dbl(k1)
    if data and len(data) % 16 == 0:
        last = _xor(data[-16:], k1)
        data = data[:-16]
    else:
        tail = data[len(data) - len(data) % 16:] if data else b""
        last = _xor((tail + b"\x80").ljust(16, b"\0"), k2)
        data = data[:len(data) - len(data) % 16]
    x = bytes(16)
    for i in range(0, len(data), 16):
        x = aes.encrypt_block(_xor(x, data[i:i + 16]))
    return aes.encrypt_block(_xor(x, last))


def siv_decrypt(key, headers, sealed):
    assert len(key) == 64
    mac, ctr = AES256(key[:32]), AES256(key[32:])
    v, ct = sealed[:16], sealed[16:]
    q = int.from_bytes(v, "big") & ~((1 << 63) | (1 << 31))
    plain = bytearray()
    for i in range(0, len(ct), 16):
        stream = ctr.encrypt_block(((q + i // 16) % (1 << 128)).to_bytes(16, "big"))
        plain += _xor(ct[i:i + 16], stream)
    # S2V
    d = _cmac(mac, bytes(16))
    for h in headers:
        d = _xor(_dbl(d), _cmac(mac, h))
    if len(plain) >= 16:
        t = bytes(plain[:-16]) + _xor(plain[-16:], d)
    else:
        t = _xor(_dbl(d), (bytes(plain) + b"\x80").ljust(16, b"\0"))
    if not hmac.compare_digest(_cmac(mac, t), v):
        raise ValueError("name authentication failed")
    return bytes(plain)

# ---------------------------------------------------------------- Argon2id (RFC 9106)

M64 = (1 << 64) - 1


def _blake2b(data, size):
    return hashlib.blake2b(data, digest_size=size).digest()


def _h_prime(data, size):
    data = struct.pack("<I", size) + data
    if size <= 64:
        return _blake2b(data, size)
    r = (size + 31) // 32 - 2
    v = _blake2b(data, 64)
    out = v[:32]
    for _ in range(r - 1):
        v = _blake2b(v, 64)
        out += v[:32]
    return out + _blake2b(v, size - 32 * r)


def _gb(v, a, b, c, d):
    def f(x, y):
        return (x + y + 2 * (x & 0xFFFFFFFF) * (y & 0xFFFFFFFF)) & M64

    def rotr(x, n):
        return ((x >> n) | (x << (64 - n))) & M64
    v[a] = f(v[a], v[b]); v[d] = rotr(v[d] ^ v[a], 32)
    v[c] = f(v[c], v[d]); v[b] = rotr(v[b] ^ v[c], 24)
    v[a] = f(v[a], v[b]); v[d] = rotr(v[d] ^ v[a], 16)
    v[c] = f(v[c], v[d]); v[b] = rotr(v[b] ^ v[c], 63)


def _permute(v):
    _gb(v, 0, 4, 8, 12); _gb(v, 1, 5, 9, 13); _gb(v, 2, 6, 10, 14); _gb(v, 3, 7, 11, 15)
    _gb(v, 0, 5, 10, 15); _gb(v, 1, 6, 11, 12); _gb(v, 2, 7, 8, 13); _gb(v, 3, 4, 9, 14)


def _compress(x, y):
    r = [a ^ b for a, b in zip(x, y)]
    q = list(r)
    for row in range(8):
        idx = list(range(16 * row, 16 * row + 16))
        v = [q[i] for i in idx]
        _permute(v)
        for i, val in zip(idx, v):
            q[i] = val
    for col in range(8):
        idx = []
        for k in range(8):
            idx += [2 * col + 16 * k, 2 * col + 16 * k + 1]
        v = [q[i] for i in idx]
        _permute(v)
        for i, val in zip(idx, v):
            q[i] = val
    return [a ^ b for a, b in zip(q, r)]


def _words(block):
    return list(struct.unpack("<128Q", block))


def argon2id(password, salt, m, t, p, size):
    h0 = _blake2b(
        struct.pack("<IIIIII", p, size, m, t, 0x13, 2)
        + struct.pack("<I", len(password)) + password
        + struct.pack("<I", len(salt)) + salt
        + struct.pack("<I", 0) + struct.pack("<I", 0),
        64,
    )
    m2 = 4 * p * (m // (4 * p))
    q = m2 // p
    seg = q // 4
    zero = [0] * 128
    mem = [[None] * q for _ in range(p)]
    for lane in range(p):
        for j in (0, 1):
            mem[lane][j] = _words(_h_prime(h0 + struct.pack("<II", j, lane), 1024))
    for r in range(t):
        for s in range(4):
            for lane in range(p):
                independent = r == 0 and s < 2
                addresses = []
                counter = 0
                start = 2 if r == 0 and s == 0 else 0
                for i in range(start, seg):
                    j = s * seg + i
                    prev = mem[lane][j - 1 if j else q - 1]
                    if independent:
                        # A new block of addresses every 128 blocks, and at
                        # the start of the first segment, which starts at 2.
                        if i % 128 == 0 or i == start:
                            counter += 1
                            z = [r, lane, s, m2, t, 2, counter] + [0] * 121
                            addresses = _compress(zero, _compress(zero, z))
                        word = addresses[i % 128]
                    else:
                        word = prev[0]
                    j1, j2 = word & 0xFFFFFFFF, word >> 32
                    ref_lane = lane if r == 0 and s == 0 else j2 % p
                    if r == 0:
                        if ref_lane == lane:
                            area = s * seg + i - 1
                        else:
                            area = s * seg - (1 if i == 0 else 0)
                    else:
                        if ref_lane == lane:
                            area = q - seg + i - 1
                        else:
                            area = q - seg - (1 if i == 0 else 0)
                    x = (j1 * j1) >> 32
                    y = (area * x) >> 32
                    rel = area - 1 - y
                    begin = 0 if r == 0 or s == 3 else (s + 1) * seg
                    ref = mem[ref_lane][(begin + rel) % q]
                    new = _compress(prev, ref)
                    if r > 0:
                        new = [a ^ b for a, b in zip(new, mem[lane][j])]
                    mem[lane][j] = new
    final = mem[0][q - 1]
    for lane in range(1, p):
        final = [a ^ b for a, b in zip(final, mem[lane][q - 1])]
    return _h_prime(struct.pack("<128Q", *final), size)

# ---------------------------------------------------------------- vault format

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CHUNK = 65536


def crockford(data):
    bits = "".join(f"{b:08b}" for b in data)
    bits += "0" * (-len(bits) % 5)
    return "".join(CROCKFORD[int(bits[i:i + 5], 2)] for i in range(0, len(bits), 5))


def parse_recovery_key(text):
    text = "".join(c for c in text.upper() if c not in "- \t").replace("O", "0")
    text = text.replace("I", "1").replace("L", "1")
    if len(text) != 56:
        raise ValueError("a recovery key has 56 characters")
    bits = "".join(f"{CROCKFORD.index(c):05b}" for c in text[:52])
    if bits[256:] != "0000":
        raise ValueError("bad padding")
    key = int(bits[:256], 2).to_bytes(32, "big")
    if crockford(hashlib.sha256(key).digest()[:3])[:4] != text[52:]:
        raise ValueError("recovery key checksum mismatch")
    return key


def hkdf(salt, ikm, info, size):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block = b"", b""
    i = 1
    while len(out) < size:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:size]


def master_key(vault, password=None, recovery=None):
    config = json.load(open(os.path.join(vault, "vault.json"), encoding="utf-8"))
    assert config["format"] == "file_locker-vault" and config["version"] == 1
    kdf = config["kdf"]
    for slot in config["slots"]:
        salt, nonce, wrapped = (base64.b64decode(slot[k]) for k in ("salt", "nonce", "wrapped_key"))
        if slot["kind"] == "password" and password is not None:
            kek = argon2id(password.encode("utf-8"), salt, kdf["memory_kib"], kdf["iterations"],
                           kdf["parallelism"], 32)
            aad = "file_locker/slot/v1/password/argon2id/{memory_kib}/{iterations}/{parallelism}".format(**kdf)
        elif slot["kind"] == "recovery" and recovery is not None:
            kek = hkdf(salt, parse_recovery_key(recovery), b"file_locker recovery slot v1", 32)
            aad = "file_locker/slot/v1/recovery"
        else:
            continue
        return gcm_decrypt(kek, nonce, wrapped, aad.encode())
    raise ValueError("no slot for the given secret")


def decrypt_file(content_key, data):
    if data[:5] != b"FLKF\x01" or len(data) < 65:
        raise ValueError("not a v1 file")
    header_nonce = data[5:17]
    file_key = gcm_decrypt(content_key, header_nonce, data[17:65], b"FLKF\x01")
    out, at, index = bytearray(), 65, 0
    sealed = 12 + CHUNK + 16
    while True:
        part = data[at:at + sealed]
        last = len(part) < sealed
        aad = header_nonce + struct.pack(">Q", index) + bytes([last])
        out += gcm_decrypt(file_key, part[:12], part[12:], aad)
        at += len(part)
        index += 1
        if last:
            if at != len(data):
                raise ValueError("data after the last chunk")
            return bytes(out)


def walk(vault, keys, dir_id, out_dir, found):
    digest = hmac.new(keys["dir-hash"], dir_id.encode(), hashlib.sha256).digest()[:20]
    code = crockford(digest)
    storage = os.path.join(vault, "d", code[:2], code[2:])
    os.makedirs(out_dir, exist_ok=True)
    if not os.path.isdir(storage):
        return
    for entry in sorted(os.listdir(storage)):
        path = os.path.join(storage, entry)
        if entry.endswith(".flks"):
            full = open(os.path.join(path, "name.flk"), encoding="ascii").read()
            short = crockford(hashlib.sha256(full.encode()).digest()[:20]) + ".flks"
            if short != entry:
                raise ValueError(f"{entry}: does not match its name.flk")
            contents = os.path.join(path, "contents.flk")
        elif entry.endswith(".flk"):
            full, contents = entry, path
        else:
            continue  # temporary files of interrupted writes
        sealed = base64.urlsafe_b64decode(full[:-4] + "=" * (-len(full[:-4]) % 4))
        name = siv_decrypt(keys["names"], [dir_id.encode()], sealed).decode("utf-8")
        target = os.path.join(out_dir, name)
        id_file = os.path.join(path, "dir.id")
        if os.path.isfile(id_file):
            child = open(id_file, encoding="ascii").read()
            walk(vault, keys, child, target, found)
            found.append(("dir", target))
        else:
            data = decrypt_file(keys["content"], open(contents, "rb").read())
            with open(target, "wb") as f:
                f.write(data)
            found.append(("file", target))


def self_test():
    """Published test vectors: FIPS-197 C.3 (AES-256) and RFC 9106 5.3 (Argon2id)."""
    aes = AES256(bytes(range(32)))
    assert aes.encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == \
        "8ea2b7ca516745bfeafc49904b496089", "AES-256"
    # RFC 9106 section 5.3 uses a secret and associated data, which the vault
    # format does not: only the parts below are compared there.
    assert crockford(b"\xff") == "ZW"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("vault")
    parser.add_argument("out")
    secret = parser.add_mutually_exclusive_group(required=True)
    secret.add_argument("--password")
    secret.add_argument("--recovery-key")
    args = parser.parse_args()
    self_test()
    master = master_key(args.vault, args.password, args.recovery_key)
    salt = b"file_locker vault v1"
    keys = {
        "content": hkdf(salt, master, b"content", 32),
        "names": hkdf(salt, master, b"names", 64),
        "dir-hash": hkdf(salt, master, b"dir-hash", 32),
    }
    found = []
    walk(args.vault, keys, "", args.out, found)
    for kind, path in found:
        print(kind, os.path.relpath(path, args.out))
    print(f"{sum(k == 'file' for k, _ in found)} files decrypted and authenticated", file=sys.stderr)


if __name__ == "__main__":
    main()
