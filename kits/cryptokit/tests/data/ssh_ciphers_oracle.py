#!/usr/bin/env python3
"""Generator of tests/data/ssh_ciphers.tsv: oracle data for Blowfish, IDEA, Twofish, Serpent, bcrypt_pbkdf and the
chacha20-poly1305@openssh.com composition.

ORACLE DATA, NOT PUBLISHED VECTORS, and never a source of constants. cryptokit never wraps, copies or depends on any
of these libraries; the Rust tests (tests/ssh_ciphers.rs) read only the generated .tsv and need neither this script nor the
libraries. Each primitive and the library that vouches for it:

  Blowfish   Python `cryptography` 46 (decrepit Blowfish, OpenSSL 3.5) AND `pycryptodome` 4.5; the script asserts they agree
             for ECB and CBC. SDCTR (RFC 4344 section 4: the counter block as a big-endian integer, wrapping at 2^64) is
             composed here from the ECB oracle.
  IDEA       OpenSSL 3.5.6 `openssl enc -idea-ecb/-idea-cbc` (legacy provider), through the command line. SDCTR composed
             from ECB.
  Twofish    GNU Nettle 3.x (libnettle-8.dll of Git for Windows) through ctypes. CBC and SDCTR composed from ECB here.
  Serpent    GNU Nettle, the same. Byte order: little-endian words in memory order (the order of Nettle and libgcrypt).
  bcrypt     Python `bcrypt` 5.0.0 `bcrypt.kdf` = OpenBSD bcrypt_pbkdf.
  sshchacha  composition: Python `cryptography` ChaCha20 (counter 0 and 1 of the IETF layout, which is DJB's layout while
             the counter stays under 2^32) and Poly1305, following the construction as the author remembers it. It is the
             same recollection as the Rust code, not a second source for it (src/sshchacha.rs says so).

Inputs are expanded from `random.Random(seed)`, fixed seeds, so the file is reproducible.

Usage:  python tests/data/ssh_ciphers_oracle.py [libnettle path] > tests/data/ssh_ciphers.tsv
"""

import ctypes
import os
import random
import subprocess
import sys
import tempfile

import bcrypt
from Crypto.Cipher import Blowfish as PCBlowfish
from cryptography.hazmat.decrepit.ciphers.algorithms import Blowfish as CBlowfish
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import poly1305

NETTLE = sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files\Git\mingw64\bin\libnettle-8.dll"
if hasattr(os, "add_dll_directory"):
    os.add_dll_directory(os.path.dirname(NETTLE))
N = ctypes.CDLL(NETTLE)
OPENSSL = os.environ.get("OPENSSL", "openssl")


def rnd(rng, n):
    return bytes(rng.randrange(256) for _ in range(n))


# ---------------------------------------------------------------------------------------------------------------- ECB
def bf_ecb(key, data, enc=True):
    a = Cipher(CBlowfish(key), modes.ECB())
    c = (a.encryptor() if enc else a.decryptor())
    r1 = c.update(data) + c.finalize()
    pc = PCBlowfish.new(key, PCBlowfish.MODE_ECB)
    # pycryptodome's Blowfish is big-endian words per block, as OpenSSL's: equal results expected
    r2 = pc.encrypt(data) if enc else pc.decrypt(data)
    assert r1 == r2, "Blowfish oracles disagree"
    return r1


def bf_cbc(key, iv, data, enc=True):
    c = Cipher(CBlowfish(key), modes.CBC(iv))
    c = c.encryptor() if enc else c.decryptor()
    r1 = c.update(data) + c.finalize()
    pc = PCBlowfish.new(key, PCBlowfish.MODE_CBC, iv)
    r2 = pc.encrypt(data) if enc else pc.decrypt(data)
    assert r1 == r2, "Blowfish CBC oracles disagree"
    return r1


def ossl_idea(mode, key, iv, data, enc=True):
    args = [OPENSSL, "enc", "-provider", "legacy", "-provider", "default", f"-idea-{mode}", "-nopad", "-K", key.hex()]
    if iv is not None:
        args += ["-iv", iv.hex()]
    if not enc:
        args.append("-d")
    return subprocess.run(args, input=data, capture_output=True, check=True).stdout


class Nettle:
    def __init__(self, name, ctx_size=16384):
        self.ctx = ctypes.create_string_buffer(ctx_size)
        self.set_key = getattr(N, f"nettle_{name}_set_key")
        self.enc = getattr(N, f"nettle_{name}_encrypt")
        self.dec = getattr(N, f"nettle_{name}_decrypt")
        self.name = name

    def key(self, k):
        self.set_key(self.ctx, ctypes.c_size_t(len(k)), k)
        return self

    def ecb(self, data, enc=True):
        out = ctypes.create_string_buffer(len(data))
        (self.enc if enc else self.dec)(self.ctx, ctypes.c_size_t(len(data)), out, data)
        return out.raw


# modes composed over an ECB function
def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_enc(ecb, bs, iv, data):
    out, prev = b"", iv
    for i in range(0, len(data), bs):
        prev = ecb(xor(data[i:i + bs], prev))
        out += prev
    return out


def sdctr(ecb, bs, iv, data):
    ctr = int.from_bytes(iv, "big")
    out = b""
    for i in range(0, len(data), bs):
        ks = ecb(ctr.to_bytes(bs, "big"))
        out += xor(data[i:i + bs], ks)
        ctr = (ctr + 1) % (1 << (8 * bs))
    return out


rows = []


def row(*fields):
    rows.append("|".join(str(f.hex() if isinstance(f, (bytes, bytearray)) else f) for f in fields))


# ------------------------------------------------------------------------------------------------------------ ciphers
# cipher|mode|key|iv|input|output   (decryption is checked by the Rust test as the inverse)
rng = random.Random(0x55481)

# Blowfish: every key length 4..56, ECB; CBC and SDCTR at the SSH lengths and more
for klen in range(4, 57):
    key = rnd(rng, klen)
    data = rnd(rng, 8 * rng.randrange(1, 5))
    row("blowfish", "ecb", key, "", data, bf_ecb(key, data))
for klen in (16, 32, 8, 24, 56, 4):
    for blocks in (1, 2, 7, 33):
        key, iv, data = rnd(rng, klen), rnd(rng, 8), rnd(rng, 8 * blocks)
        row("blowfish", "cbc", key, iv, data, bf_cbc(key, iv, data))
        ecb = lambda b, key=key: bf_ecb(key, b)
        row("blowfish", "ctr", key, iv, data, sdctr(ecb, 8, iv, data))
# a counter that wraps the 64-bit block
key = rnd(rng, 32)
iv = b"\xff" * 8
data = rnd(rng, 8 * 4)
row("blowfish", "ctr", key, iv, data, sdctr(lambda b: bf_ecb(key, b), 8, iv, data))

# IDEA
for _ in range(24):
    key, iv, data = rnd(rng, 16), rnd(rng, 8), rnd(rng, 8 * rng.randrange(1, 6))
    row("idea", "ecb", key, "", data, ossl_idea("ecb", key, None, data))
for blocks in (1, 2, 9, 40):
    key, iv, data = rnd(rng, 16), rnd(rng, 8), rnd(rng, 8 * blocks)
    row("idea", "cbc", key, iv, data, ossl_idea("cbc", key, iv, data))
    ecb = lambda b, key=key: ossl_idea("ecb", key, None, b)
    row("idea", "ctr", key, iv, data, sdctr(ecb, 8, iv, data))
# the edge keys and blocks: zero and ones (the zero-means-65536 rule of the multiplication)
for key in (bytes(16), b"\xff" * 16, bytes([0, 1] * 8)):
    for data in (bytes(8), b"\xff" * 8, bytes([0, 1, 0, 0, 0xff, 0xff, 0, 1])):
        row("idea", "ecb", key, "", data, ossl_idea("ecb", key, None, data))

# Twofish and Serpent
for name, lens in (("twofish", (16, 24, 32)), ("serpent", tuple(range(16, 33)))):
    for klen in lens:
        for blocks in (1, 3):
            key, iv, data = rnd(rng, klen), rnd(rng, 16), rnd(rng, 16 * blocks)
            o = Nettle(name).key(key)
            ecb = lambda b, o=o: o.ecb(b)
            row(name, "ecb", key, "", data, o.ecb(data))
            row(name, "cbc", key, iv, data, cbc_enc(ecb, 16, iv, data))
            row(name, "ctr", key, iv, data, sdctr(ecb, 16, iv, data))
    # structured keys and blocks
    for klen in (16, 24, 32) if name == "twofish" else (16, 24, 32):
        for key in (bytes(klen), b"\xff" * klen, bytes(range(klen))):
            for data in (bytes(16), b"\xff" * 16, bytes(range(16))):
                o = Nettle(name).key(key)
                row(name, "ecb", key, "", data, o.ecb(data))
# a wrapping 128-bit counter
for name in ("twofish", "serpent"):
    key = rnd(rng, 32)
    o = Nettle(name).key(key)
    iv = b"\xff" * 15 + b"\xfe"
    data = rnd(rng, 16 * 4)
    row(name, "ctr", key, iv, data, sdctr(lambda b, o=o: o.ecb(b), 16, iv, data))

# ----------------------------------------------------------------------------------------------------- bcrypt_pbkdf
# bcrypt|password|salt|rounds|outlen|output
rng = random.Random(0x6BC12)
cases = []
for outlen in (1, 2, 16, 31, 32, 33, 48, 64, 65, 100, 127, 128, 200, 256, 512):
    cases.append((rnd(rng, rng.randrange(1, 40)), rnd(rng, rng.randrange(1, 30)), rng.choice((1, 2, 3, 4)), outlen))
for rounds in (1, 2, 5, 16):
    cases.append((rnd(rng, 12), rnd(rng, 16), rounds, 48))
cases.append((b"x" * 72, b"s" * 16, 2, 64))
cases.append((b"x" * 200, b"s" * 64, 2, 64))  # a password past bcrypt's 72 octets: SHA-512 first, so all of it counts
cases.append((b"p", b"\x00" * 16, 1, 32))
cases.append((bytes(range(256)), bytes(range(1, 100)), 2, 80))
for pw, salt, rounds, outlen in cases:
    out = bcrypt.kdf(password=pw, salt=salt, desired_key_bytes=outlen, rounds=rounds, ignore_few_rounds=True)
    row("bcrypt", pw, salt, rounds, outlen, out)

# ---------------------------------------------------------------------------------------------- ssh chacha20-poly1305
# sshchacha|key(64)|seq|aadlen|plaintext|ciphertext|tag


def chacha_stream(key, counter, seq, data):
    nonce = counter.to_bytes(4, "little") + b"\x00\x00\x00\x00" + seq.to_bytes(8, "big")
    c = Cipher(algorithms.ChaCha20(key, nonce), mode=None).encryptor()
    return c.update(data)


rng = random.Random(0x55C4A)
for i in range(200):
    key = rnd(rng, 64)
    seq = rng.choice((0, 1, 2, 255, 256, 0xFFFFFFFF, rng.getrandbits(32), rng.getrandbits(32)))
    aadlen = 4 if i % 5 else 0
    n = rng.choice((0, 1, 15, 16, 17, 31, 32, 60, 63, 64, 65, 100, 127, 128, 129, 200, 256, 300, 513, 1000))
    n = max(n, aadlen)
    pt = rnd(rng, n)
    main, header = key[:32], key[32:]
    polykey = chacha_stream(main, 0, seq, bytes(32))
    ct_head = chacha_stream(header, 0, seq, pt[:aadlen]) if aadlen else b""
    ct_body = chacha_stream(main, 1, seq, pt[aadlen:]) if n > aadlen else b""
    ct = ct_head + ct_body
    tag = poly1305.Poly1305.generate_tag(polykey, ct)
    row("sshchacha", key, seq, aadlen, pt, ct, tag)

print("# Oracle data (not published vectors; never a source of constants), made by tests/data/ssh_ciphers_oracle.py. The Rust tests")
print("# (tests/ssh_ciphers.rs) read only this file. See the script's header for the library that vouches for each family.")
print("# cipher|mode|key|iv|input|output        (hex; ctr is SDCTR of RFC 4344 section 4: the whole block, big-endian, incremented)")
print("# bcrypt|password|salt|rounds|outlen|output")
print("# sshchacha|key(64)|seq|aadlen|plaintext|ciphertext|tag")
print("\n".join(rows))
