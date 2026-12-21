#!/usr/bin/env python3
"""Generator of the oracle tables of the algorithms added in round 13: tests/data/{xchacha,xts,sm3,sm4,ripemd,whirlpool}_oracle.tsv.

ORACLE DATA, NOT PUBLISHED VECTORS, and never a source of constants. OpenSSL 3.5.x (through the Python `cryptography` package
that links it, through `hashlib`, and through the `openssl` command line for Whirlpool, which is in the legacy provider) is
a second, independent implementation: cryptokit never wraps, copies or depends on it. The Rust tests read only the .tsv files.

    python tests/data/new_algos_oracle.py            (rewrites the six files; deterministic)
    OPENSSL=/mingw64/bin/openssl python tests/data/new_algos_oracle.py

XChaCha20 and HChaCha20 are not in OpenSSL. HChaCha20 is derived from the *pre-addition* state of OpenSSL's ChaCha20: the
keystream block is `rounds(state) + state`, so `keystream - state` (mod 2^32) is `rounds(state)`, and HChaCha20 is its words
0 to 3 and 12 to 15. XChaCha20 is OpenSSL's ChaCha20 under that subkey with the nonce `0^4 || nonce[16:24]`, and
XChaCha20-Poly1305 is OpenSSL's ChaCha20-Poly1305 under it. The construction is the draft's; the primitives are OpenSSL's.
"""

import hashlib
import os
import random
import struct
import subprocess
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

HERE = os.path.dirname(os.path.abspath(__file__))
OPENSSL = os.environ.get("OPENSSL", "openssl")


def version():
    import cryptography.hazmat.backends.openssl.backend as b  # noqa: F401
    from cryptography.hazmat.backends import default_backend
    return "OpenSSL " + default_backend().openssl_version_text()


def head(name, columns):
    return "# %s oracle data (not published vectors; never a source of constants), made by tests/data/new_algos_oracle.py with %s\n# columns: %s\n" % (name, version(), columns)


def write(name, text):
    with open(os.path.join(HERE, name), "w", newline="\n") as f:
        f.write(text)
    print("wrote", name, file=sys.stderr)


def pat(seed, n):
    """xorshift32 expansion, the same as `pat` in tests/*.rs of this round."""
    x = (seed * 2654435761 + 1) & 0xFFFFFFFF or 1
    out = bytearray()
    for _ in range(n):
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        out.append(x & 0xFF)
    return bytes(out)


# ---------------------------------------------------------------- XChaCha20

CONST = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def chacha_keystream(key, counter, nonce12, nbytes):
    full = struct.pack("<I", counter) + nonce12
    enc = Cipher(algorithms.ChaCha20(key, full), mode=None).encryptor()
    return enc.update(b"\0" * nbytes)


def hchacha20(key, nonce16):
    """From the pre-addition state of OpenSSL's ChaCha20 block over (key, counter = nonce16[0:4], nonce = nonce16[4:16])."""
    ks = struct.unpack("<16I", chacha_keystream(key, struct.unpack("<I", nonce16[:4])[0], nonce16[4:], 64))
    init = list(CONST) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    pre = [(k - i) & 0xFFFFFFFF for k, i in zip(ks, init)]
    return struct.pack("<8I", *(pre[0:4] + pre[12:16]))


def xchacha_subkey(key, nonce24):
    return hchacha20(key, nonce24[:16]), b"\0\0\0\0" + nonce24[16:]


def xchacha():
    rnd = random.Random(1300)
    lines = []
    # the draft's example (appendix A.3.1) as recalled; the oracle must reproduce it
    k = bytes(range(32))
    n = bytes.fromhex("000000090000004a0000000031415927")
    assert hchacha20(k, n).hex() == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    for i in range(24):
        key = rnd.randbytes(32)
        n16 = rnd.randbytes(16)
        lines.append("hchacha\t%s\t%s\t%s" % (key.hex(), n16.hex(), hchacha20(key, n16).hex()))
    lines.append("hchacha\t%s\t%s\t%s" % (k.hex(), n.hex(), hchacha20(k, n).hex()))
    for i in range(24):
        key = rnd.randbytes(32)
        nonce = rnd.randbytes(24)
        counter = rnd.choice([0, 1, 2, 0xFFFFFF00])
        n = rnd.choice([0, 1, 63, 64, 65, 255, 256, 257, 700])
        if counter == 0xFFFFFF00:
            n = min(n, 700)
        sub, n12 = xchacha_subkey(key, nonce)
        lines.append("stream\t%s\t%s\t%d\t%s" % (key.hex(), nonce.hex(), counter, chacha_keystream(sub, counter, n12, n).hex()))
    # the draft's AEAD example as recalled
    key = bytes(range(0x80, 0xA0))
    nonce = bytes(range(0x40, 0x58))
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    sub, n12 = xchacha_subkey(key, nonce)
    ct = ChaCha20Poly1305(sub).encrypt(n12, pt, aad)
    assert ct[:8].hex() == "bd6d179d3e83d43b" and ct[-16:].hex() == "c0875924c1c7987947deafd8780acf49"
    cases = [(key, nonce, aad, pt)]
    for i in range(40):
        cases.append((rnd.randbytes(32), rnd.randbytes(24), rnd.randbytes(rnd.choice([0, 1, 12, 16, 33])), rnd.randbytes(rnd.choice([0, 1, 15, 16, 17, 63, 64, 65, 200]))))
    for key, nonce, aad, pt in cases:
        sub, n12 = xchacha_subkey(key, nonce)
        ct = ChaCha20Poly1305(sub).encrypt(n12, pt, aad)
        lines.append("aead\t%s\t%s\t%s\t%s\t%s\t%s" % (key.hex(), nonce.hex(), aad.hex(), pt.hex(), ct[:-16].hex(), ct[-16:].hex()))
    write("xchacha_oracle.tsv", head("XChaCha20-Poly1305", "hchacha|key|nonce16|out ; stream|key|nonce24|counter|keystream ; aead|key|nonce24|aad|pt|ct|tag") + "\n".join(lines) + "\n")


# ---------------------------------------------------------------- XTS

def xts():
    rnd = random.Random(1301)
    lines = []
    for klen in (32, 64):
        for n in list(range(16, 81)) + [127, 128, 129, 511, 512, 1024]:
            key = rnd.randbytes(klen)
            tweak = rnd.randbytes(16)
            pt = rnd.randbytes(n)
            enc = Cipher(algorithms.AES(key), modes.XTS(tweak)).encryptor()
            ct = enc.update(pt) + enc.finalize()
            assert len(ct) == n
            lines.append("%s\t%s\t%s\t%s" % (key.hex(), tweak.hex(), pt.hex(), ct.hex()))
    # IEEE 1619-2007 annex B vector 1 as recalled (all-zero is refused by OpenSSL: equal halves), so vector 2 style: distinct halves
    write("xts_oracle.tsv", head("AES-XTS", "key (K1||K2)|tweak|plaintext|ciphertext (OpenSSL AES-128-XTS and AES-256-XTS, ciphertext stealing for a partial last block)") + "\n".join(lines) + "\n")


# ---------------------------------------------------------------- hashes

def million_a():
    return b"a" * 1000000


def hash_table(name, fn, label):
    lines = []
    for n in list(range(0, 130)) + [150, 191, 192, 193, 255, 256, 257, 300]:
        m = pat(n + 7, n)
        lines.append("%s\t%s" % (m.hex() or "-", fn(m).hex()))
    lines.append("million_a\t%s" % fn(million_a()).hex())
    write(name, head(label, "message hex ('-' empty) | digest ; the last row is 1 000 000 octets of 0x61") + "\n".join(lines) + "\n")


def whirlpool(m):
    p = subprocess.run([OPENSSL, "dgst", "-provider", "legacy", "-provider", "default", "-whirlpool", "-binary"], input=m, capture_output=True, check=True)
    return p.stdout


def hashes():
    hash_table("sm3_oracle.tsv", lambda m: hashlib.new("sm3", m).digest(), "SM3")
    hash_table("ripemd_oracle.tsv", lambda m: hashlib.new("ripemd160", m).digest(), "RIPEMD-160")
    hash_table("whirlpool_oracle.tsv", whirlpool, "Whirlpool")


# ---------------------------------------------------------------- SM4

def sm4():
    rnd = random.Random(1302)
    lines = []
    for _ in range(2000):
        key, pt = rnd.randbytes(16), rnd.randbytes(16)
        e = Cipher(algorithms.SM4(key), modes.ECB()).encryptor()
        lines.append("ecb\t%s\t-\t%s\t%s" % (key.hex(), pt.hex(), (e.update(pt) + e.finalize()).hex()))
    for _ in range(40):
        key, iv = rnd.randbytes(16), rnd.randbytes(16)
        pt = rnd.randbytes(rnd.choice([16, 32, 48, 160]))
        e = Cipher(algorithms.SM4(key), modes.CBC(iv)).encryptor()
        lines.append("cbc\t%s\t%s\t%s\t%s" % (key.hex(), iv.hex(), pt.hex(), (e.update(pt) + e.finalize()).hex()))
        e = Cipher(algorithms.SM4(key), modes.CTR(iv)).encryptor()
        pt = rnd.randbytes(rnd.choice([1, 15, 16, 17, 100]))
        lines.append("ctr\t%s\t%s\t%s\t%s" % (key.hex(), iv.hex(), pt.hex(), (e.update(pt) + e.finalize()).hex()))
    write("sm4_oracle.tsv", head("SM4", "mode|key|iv ('-' for ECB)|plaintext|ciphertext") + "\n".join(lines) + "\n")


if __name__ == "__main__":
    xchacha()
    xts()
    hashes()
    sm4()
