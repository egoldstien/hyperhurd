#!/usr/bin/env python3
"""Generator of the symmetric, hash, MAC and KDF cross-check tables under tests/data/ossl_sym_*.tsv.

ORACLE DATA, NOT PUBLISHED VECTORS, and never a source of constants. OpenSSL 3.5.6 (the `libcrypto` that the `openssl`
CLI and Python's `cryptography` link, default and legacy providers) is driven through `ctypes` as a second, independent
implementation: cryptokit never wraps, copies or depends on it. The Rust tests (tests/crosscheck_sym.rs) read only the
generated .tsv files and need neither this script nor OpenSSL.

Inputs are not stored: a row carries the length and a 32-bit seed, and both this script and the Rust test expand them
with the same xorshift32 (`pat`). Keys, IVs and nonces are stored in hex; they come from `random.Random(1100 + ...)`.

Usage:  python tests/data/ossl_sym_oracle.py [libcrypto path]   (rewrites tests/data/ossl_sym_*.tsv; deterministic)
Where a Python standard-library implementation exists (hashlib, hmac, zlib) the script asserts it agrees with OpenSSL.
"""

import ctypes
import hashlib
import hmac as pyhmac
import os
import random
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
DLL = sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files\Git\mingw64\bin\libcrypto-3-x64.dll"
if hasattr(os, "add_dll_directory"):
    os.add_dll_directory(os.path.dirname(DLL))
C = ctypes.CDLL(DLL)
vp, cp, sz, ui, ci = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint, ctypes.c_int
for fn, res in [
    ("OpenSSL_version", cp), ("OSSL_PROVIDER_load", vp), ("EVP_CIPHER_fetch", vp), ("EVP_CIPHER_CTX_new", vp),
    ("EVP_MD_fetch", vp), ("EVP_MD_CTX_new", vp), ("EVP_MAC_fetch", vp), ("EVP_MAC_CTX_new", vp),
    ("EVP_KDF_fetch", vp), ("EVP_KDF_CTX_new", vp),
]:
    getattr(C, fn).restype = res
VERSION = C.OpenSSL_version(0).decode()
for p in (b"default", b"legacy"):
    assert C.OSSL_PROVIDER_load(None, p)


class OsslParam(ctypes.Structure):
    _fields_ = [("key", cp), ("data_type", ui), ("data", vp), ("data_size", sz), ("return_size", sz)]


def params(items):
    """items: (name, kind, value); kind 'u' uint64, 's' utf8 string, 'o' octets, 'n' octet buffer to receive (size)."""
    arr = (OsslParam * (len(items) + 1))()
    keep = []
    for i, (k, kind, v) in enumerate(items):
        if kind == "u":
            buf = ctypes.c_uint64(v)
            arr[i] = OsslParam(k.encode(), 2, ctypes.cast(ctypes.byref(buf), vp), 8, ctypes.c_size_t(-1).value)
        elif kind == "s":
            buf = ctypes.create_string_buffer(v.encode())
            arr[i] = OsslParam(k.encode(), 4, ctypes.cast(buf, vp), len(v), ctypes.c_size_t(-1).value)
        elif kind == "o":
            buf = ctypes.create_string_buffer(bytes(v), max(len(v), 1))
            arr[i] = OsslParam(k.encode(), 5, ctypes.cast(buf, vp), len(v), ctypes.c_size_t(-1).value)
        elif kind == "n":  # output octets of length v (v may be 0), data null when asked for the size only
            buf = ctypes.create_string_buffer(max(v, 1))
            arr[i] = OsslParam(k.encode(), 5, ctypes.cast(buf, vp), v, ctypes.c_size_t(-1).value)
        elif kind == "t":  # tag length announcement: octet string with NULL data
            buf = None
            arr[i] = OsslParam(k.encode(), 5, None, v, ctypes.c_size_t(-1).value)
        keep.append(buf)
    return arr, keep


def pat(seed, n):
    """The shared input expansion: xorshift32 from `seed`, one octet per step (the top octet of the state)."""
    x = seed & 0xFFFFFFFF
    if x == 0:
        x = 1
    out = bytearray()
    for _ in range(n):
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        out.append(x >> 24)
    return bytes(out)


# ---------------------------------------------------------------------------------------------------------------- cipher
def cipher(name, key, iv, data, enc=True, aad=b"", taglen=0, tag=None, prm=(), aads=None, wrap=False, bits=None):
    """One EVP cipher operation. Returns (output, tag). prm: params applied before the key (keylen, rounds, ...).
    aads: several AAD updates (SIV)."""
    ci_ = C.EVP_CIPHER_fetch(None, name.encode(), None)
    assert ci_, name
    ctx = C.EVP_CIPHER_CTX_new()
    if wrap:
        C.EVP_CIPHER_CTX_set_flags(ctypes.c_void_p(ctx), 1)
    pre = list(prm)
    if bits:
        pre.append(("use-bits", "u", 1))
    early = "CCM" in name.upper()
    if taglen and ("CCM" in name.upper() or "OCB" in name.upper()) and not (early and tag is not None):
        pre.append(("tag", "t", taglen))  # the tag length is announced before the key (OCB mixes it into the nonce)
    if taglen and tag is not None and early:
        pre.append(("tag", "o", tag))
    pa, k1 = params(pre) if pre else (None, None)
    assert C.EVP_CipherInit_ex2(ctypes.c_void_p(ctx), ctypes.c_void_p(ci_), None, None, 1 if enc else 0, pa) == 1, (name, "init1")
    # the AEAD tag on decryption goes in after the key and IV
    pa2 = None
    if taglen and tag is not None and not early:
        pa2, k2 = params([("tag", "o", tag)])
    assert C.EVP_CipherInit_ex2(ctypes.c_void_p(ctx), None, key or None, iv or None, 1 if enc else 0, None) == 1, (name, "init2")
    C.EVP_CIPHER_CTX_set_padding(ctypes.c_void_p(ctx), 0)
    if pa2 is not None:
        assert C.EVP_CIPHER_CTX_set_params(ctypes.c_void_p(ctx), pa2) == 1, (name, "tagset")
    outl = ctypes.c_int()
    is_ccm = "CCM" in name.upper()
    if is_ccm:
        assert C.EVP_CipherUpdate(ctypes.c_void_p(ctx), None, ctypes.byref(outl), None, len(data)) == 1, "ccm len"
    if aads is None:
        aads = [aad] if aad else []
    for a in aads:
        assert C.EVP_CipherUpdate(ctypes.c_void_p(ctx), None, ctypes.byref(outl), a, len(a)) == 1, (name, "aad")
    out = ctypes.create_string_buffer(len(data) + 64)
    n = 0
    if len(data) or bits or is_ccm or "SIV" in name.upper():
        inl = bits if bits else len(data)
        r = C.EVP_CipherUpdate(ctypes.c_void_p(ctx), out, ctypes.byref(outl), data if (len(data) or enc or "SIV" in name.upper()) else None, inl)
        if r != 1:
            return None, None
        n = outl.value if not bits else (bits + 7) // 8
        res = bytes(out.raw[: (n if not bits else len(data))])
    else:
        res = b""
    fin = ctypes.create_string_buffer(64)
    r = C.EVP_CipherFinal_ex(ctypes.c_void_p(ctx), fin, ctypes.byref(outl))
    if r != 1:
        return None, None
    res += fin.raw[: outl.value]
    t = b""
    if taglen and enc:
        pg, kg = params([("tag", "n", taglen)])
        assert C.EVP_CIPHER_CTX_get_params(ctypes.c_void_p(ctx), pg) == 1, (name, "tagget")
        t = ctypes.string_at(pg[0].data, taglen)
    C.EVP_CIPHER_CTX_free(ctypes.c_void_p(ctx))
    return res, t


def siv(key, ad_list, data, enc=True, tag=None):
    """AES-SIV (RFC 5297): output is the plaintext-length body; tag = the synthetic IV (16 octets)."""
    name = {32: "AES-128-SIV", 48: "AES-192-SIV", 64: "AES-256-SIV"}[len(key)]
    return cipher(name, key, None, data, enc, taglen=16, tag=tag, aads=ad_list)


def cmac(name, key, data, prm=()):
    return mac("CMAC", key, data, [("cipher", "s", name)] + list(prm))


# ------------------------------------------------------------------------------------------------------------------ mac
def mac(name, key, data, prm=(), outlen=None, parts=None):
    m = C.EVP_MAC_fetch(None, name.encode(), None)
    assert m, name
    ctx = C.EVP_MAC_CTX_new(ctypes.c_void_p(m))
    pa, k = params(list(prm)) if prm else (None, None)
    assert C.EVP_MAC_init(ctypes.c_void_p(ctx), key, len(key), pa) == 1, (name, "init")
    for part in parts if parts is not None else [data]:
        assert C.EVP_MAC_update(ctypes.c_void_p(ctx), part, len(part)) == 1
    n = C.EVP_MAC_CTX_get_mac_size(ctypes.c_void_p(ctx)) if outlen is None else outlen
    out = ctypes.create_string_buffer(max(n, 1) + 8)
    ol = ctypes.c_size_t()
    assert C.EVP_MAC_final(ctypes.c_void_p(ctx), out, ctypes.byref(ol), len(out)) == 1, (name, "final")
    return out.raw[: ol.value]


# ---------------------------------------------------------------------------------------------------------------- digest
def digest(name, data, xoflen=None):
    md = C.EVP_MD_fetch(None, name.encode(), None)
    assert md, name
    ctx = C.EVP_MD_CTX_new()
    assert C.EVP_DigestInit_ex2(ctypes.c_void_p(ctx), ctypes.c_void_p(md), None) == 1
    assert C.EVP_DigestUpdate(ctypes.c_void_p(ctx), data, len(data)) == 1
    if xoflen is not None:
        out = ctypes.create_string_buffer(max(xoflen, 1))
        assert C.EVP_DigestFinalXOF(ctypes.c_void_p(ctx), out, xoflen) == 1
        return out.raw[:xoflen]
    out = ctypes.create_string_buffer(64)
    ol = ctypes.c_uint()
    assert C.EVP_DigestFinal_ex(ctypes.c_void_p(ctx), out, ctypes.byref(ol)) == 1
    return out.raw[: ol.value]


# -------------------------------------------------------------------------------------------------------------------- kdf
def kdf(name, outlen, prm):
    k = C.EVP_KDF_fetch(None, name.encode(), None)
    assert k, name
    ctx = C.EVP_KDF_CTX_new(ctypes.c_void_p(k))
    pa, keep = params(prm)
    out = ctypes.create_string_buffer(max(outlen, 1))
    if C.EVP_KDF_derive(ctypes.c_void_p(ctx), out, outlen, pa) != 1:
        return None
    return out.raw[:outlen]


def hx(b):
    return b.hex()


def write(name, header, rows):
    path = os.path.join(HERE, name)
    with open(path, "w", newline="\n") as f:
        for h in header:
            f.write("# " + h + "\n")
        for r in rows:
            f.write("|".join(str(x) for x in r) + "\n")
    print(f"{name}: {len(rows)} rows, {os.path.getsize(path)} bytes")


COMMON = [
    f"Oracle data (not published vectors; never a source of constants), made by tests/data/ossl_sym_oracle.py with {VERSION}",
    "(default and legacy providers, driven through ctypes). The Rust tests read only this file. Inputs are not stored:",
    "a row carries a length and a seed and both sides expand it with xorshift32 (pat in the script, `pat` in tests/crosscheck_sym.rs).",
]

LENS = list(range(0, 41)) + [47, 48, 49, 50, 63, 64, 65, 79, 80, 81, 95, 96, 97, 111, 112, 113, 127, 128, 129, 130, 255, 256, 257, 1000]
BLK16 = [16, 32, 48, 64, 80, 96, 112, 128, 256, 1024]  # lengths for ECB/CBC, 16-octet blocks
BLK8 = [8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 96, 104, 112, 120, 128, 256, 1024]


def rb(r, n):
    return bytes(r.getrandbits(8) for _ in range(n))


def gen_ciphers():
    r = random.Random(1101)
    rows = []
    seedc = [1000]

    def add(cipher_name, mode, key, iv, param, aadlen, taglen, ln, out, tag):
        rows.append((cipher_name, mode, hx(key), hx(iv), param, aadlen, taglen, ln, seedc[0], hx(out), hx(tag)))

    def nextseed():
        seedc[0] += 1
        return seedc[0]

    skipped = set()

    def emit(cname, mode, key, iv, param, ln, evp, aadlen=0, taglen=0, prm=(), bits=None, aadseed=None):
        if not C.EVP_CIPHER_fetch(None, evp.encode(), None):
            skipped.add(evp)
            return
        s = nextseed()
        data = pat(s, ln)
        aad = pat(s + 500000, aadlen) if aadlen else b""
        out, tag = cipher(evp, key, iv, data, True, aad, taglen, None, prm, bits=bits)
        assert out is not None, (evp, mode, ln)
        # decrypt must round trip in OpenSSL too
        back, _ = cipher(evp, key, iv, out, False, aad, taglen, tag if taglen else None, prm, bits=bits)
        assert back == data or bits, (evp, mode, ln, "oracle round trip")
        add(cname, mode, key, iv, param, aadlen, taglen, ln, out, tag)

    # 16-octet-block ciphers: key sizes cycle with the length so every size meets every mode
    fam = {
        "camellia": ([16, 24, 32], "CAMELLIA-{b}-{m}"),
        "aria": ([16, 24, 32], "ARIA-{b}-{m}"),
        "aes": ([16, 24, 32], "AES-{b}-{m}"),
        "seed": ([16], "SEED-{m}"),
    }
    for cname, (ks, pattern) in fam.items():
        def evp(klen, m):
            return pattern.format(b=klen * 8, m=m)
        for mode, lens in [("ecb", BLK16), ("cbc", BLK16), ("cfb", LENS), ("cfb8", LENS[:45] + LENS[-6:]), ("cfb1", LENS[:20] + [47, 48, 49, 63, 64, 65, 129, 130]),
                           ("ofb", LENS)] + ([("ctr", LENS)] if cname != "seed" else []):
            for i, ln in enumerate(lens):
                klen = ks[i % len(ks)]
                key = rb(r, klen)
                iv = b"" if mode == "ecb" else rb(r, 16)
                if mode == "ctr" and i % 5 == 0:
                    iv = b"\xff" * 8 + rb(r, 8)[:0] + bytes([0xFF - (i % 3)] * 8)  # carries across the low 64 bits
                if mode == "ctr" and i % 7 == 3:
                    iv = b"\xff" * 16  # wraps the whole counter
                emit(cname, mode, key, iv, "", ln, evp(klen, mode.upper()))
        # CFB1 over a bit count (EVP_CIPH_FLAG_LENGTH_BITS), inputs of ceil(n/8) octets
        for i, nb in enumerate([1, 2, 3, 7, 8, 9, 15, 17, 31, 33, 100, 127, 129, 130 * 8 - 3] if C.EVP_CIPHER_fetch(None, evp(ks[0], "CFB1").encode(), None) else []):
            klen = ks[i % len(ks)]
            key, iv = rb(r, klen), rb(r, 16)
            s = nextseed()
            data = pat(s, (nb + 7) // 8)
            out, _ = cipher(evp(klen, "CFB1"), key, iv, data, True, bits=nb)
            rows.append((cname, "cfb1bits", hx(key), hx(iv), nb, 0, 0, len(data), s, hx(out), ""))
        # CMAC
        for i, ln in enumerate(LENS):
            klen = ks[i % len(ks)]
            key = rb(r, klen)
            s = nextseed()
            data = pat(s, ln)
            t = cmac(evp(klen, "CBC"), key, data)
            rows.append((cname, "cmac", hx(key), "", "", 0, len(t), ln, s, hx(t), ""))
        # CTS (OpenSSL CBC-CTS with cts_mode CS1, CS2, CS3), 16 octets and over
        if cname in ("aes", "camellia"):
            for v in ("CS1", "CS2", "CS3"):
                for i, ln in enumerate([l for l in LENS if l >= 16]):
                    klen = ks[i % len(ks)]
                    key, iv = rb(r, klen), rb(r, 16)
                    emit(cname, "cts", key, iv, v, ln, evp(klen, "CBC-CTS"), prm=[("cts_mode", "s", v)])
    # GCM and CCM: AES, ARIA
    for cname in ("aes", "aria"):
        ks = [16, 24, 32]
        pfx = "AES" if cname == "aes" else "ARIA"
        for i, ln in enumerate(LENS):
            klen = ks[i % 3]
            key = rb(r, klen)
            ivlen = [12, 12, 12, 1, 8, 16, 20, 60][i % 8]
            tl = [16, 16, 12, 8, 4, 13, 14, 15][i % 8]
            aadlen = [0, 1, 13, 16, 17, 31, 64, 100][(i * 3) % 8]
            iv = rb(r, ivlen)
            emit(cname, "gcm", key, iv, "", ln, f"{pfx}-{klen*8}-GCM", aadlen, tl, prm=[("ivlen", "u", ivlen)])
        for i, ln in enumerate(LENS):
            klen = ks[i % 3]
            key = rb(r, klen)
            nl = 7 + (i % 7)
            tl = [4, 6, 8, 10, 12, 14, 16][(i // 2) % 7]
            aadlen = [0, 1, 13, 14, 15, 16, 17, 31, 64, 100][(i * 7) % 10]
            iv = rb(r, nl)
            emit(cname, "ccm", key, iv, "", ln, f"{pfx}-{klen*8}-CCM", aadlen, tl, prm=[("ivlen", "u", nl)])
    # CCM with large AAD (the 2^16-2^32 length encodings) and big messages
    for i, (ln, al) in enumerate([(100, 65280), (100, 65536), (33, 70000), (0, 65535)]):
        key, iv = rb(r, 16), rb(r, 13)
        emit("aes", "ccm", key, iv, "", ln, "AES-128-CCM", al, 16, prm=[("ivlen", "u", 13)])
    # OCB (AES): nonce 1..15, tag 1..16
    for i, ln in enumerate(LENS):
        klen = [16, 24, 32][i % 3]
        key = rb(r, klen)
        nl = 1 + (i * 5) % 15
        tl = 16 if i % 3 else [1, 4, 8, 12, 15][i % 5]
        aadlen = [0, 1, 15, 16, 17, 31, 32, 100][(i * 3) % 8]
        iv = rb(r, nl)
        emit("aes", "ocb", key, iv, "", ln, f"AES-{klen*8}-OCB", aadlen, tl, prm=[("ivlen", "u", nl)])
    # key wrap and wrap with padding (AES): the output is the wrapped key
    for i, ln in enumerate(list(range(16, 80, 8)) + [128, 1024]):
        klen = [16, 24, 32][i % 3]
        key = rb(r, klen)
        s = nextseed()
        data = pat(s, ln)
        iv = b"" if i % 2 == 0 else rb(r, 8)
        out, _ = cipher(f"id-aes{klen*8}-wrap", key, iv or None, data, True, wrap=True)
        assert out is not None
        rows.append(("aes", "wrap", hx(key), hx(iv), "", 0, 0, ln, s, hx(out), ""))
    for i, ln in enumerate(list(range(1, 50)) + [63, 64, 65, 127, 128, 129, 1000]):
        klen = [16, 24, 32][i % 3]
        key = rb(r, klen)
        s = nextseed()
        data = pat(s, ln)
        out, _ = cipher(f"id-aes{klen*8}-wrap-pad", key, None, data, True, wrap=True)
        assert out is not None
        rows.append(("aes", "wrappad", hx(key), "", "", 0, 0, ln, s, hx(out), ""))
    # SIV (RFC 5297 over AES-CMAC): zero to three AD strings, the last may be the nonce
    for i, ln in enumerate(LENS):
        klen = [32, 48, 64][i % 3]
        key = rb(r, klen)
        s = nextseed()
        data = pat(s, ln)
        nad = i % 4
        adl = [0, 1, 16, 17, 33, 100][(i * 5) % 6]
        ads = [pat(s + 7000 + j, (adl + 3 * j) % 40) for j in range(nad)]
        out, t = siv(key, ads, data)
        assert out is not None
        back, _ = siv(key, ads, out, False, t)
        assert back == data
        rows.append(("aes", "siv", hx(key), "", ",".join(str(len(a)) for a in ads), 0, 16, ln, s, hx(out), hx(t)))

    # ChaCha20 (OpenSSL's IV is the 32-bit little-endian block counter then the 96-bit nonce) and ChaCha20-Poly1305
    for i, ln in enumerate(LENS):
        key = rb(r, 32)
        ctrv = [0, 1, 2, 0xFFFF, 0x7FFFFFFF, 0xFFFFFF00][i % 6]
        iv = ctrv.to_bytes(4, "little") + rb(r, 12)
        emit("chacha", "stream", key, iv, "", ln, "ChaCha20")
    for i, ln in enumerate(LENS):
        key, iv = rb(r, 32), rb(r, 12)
        aadlen = [0, 1, 13, 16, 17, 31, 64, 100, 129][(i * 3) % 9]
        emit("chacha", "aead", key, iv, "", ln, "ChaCha20-Poly1305", aadlen, 16)

    # 64-bit block ciphers
    def small(cname, evp_of, keys, mode_lens, extra=None):
        for mode, lens in mode_lens:
            for i, ln in enumerate(lens):
                key = keys(i)
                param, prm = (extra(i, key) if extra else ("", []))
                iv = b"" if mode == "ecb" else rb(r, 8)
                evp = evp_of(i, key, mode)
                if mode == "cmac":
                    s = nextseed()
                    data = pat(s, ln)
                    t = mac("CMAC", key, data, [("cipher", "s", evp_of(i, key, "CBC"))] + prm)
                    rows.append((cname, "cmac", hx(key), "", param, 0, len(t), ln, s, hx(t), ""))
                    continue
                emit(cname, mode, key, iv, param, ln, evp, prm=prm)

    ml = [("ecb", BLK8), ("cbc", BLK8), ("cfb", LENS), ("cfb8", LENS[:45]), ("cfb1", LENS[:20] + [63, 64, 65]), ("ofb", LENS), ("cmac", LENS)]
    small("des", lambda i, k, m: f"DES-{m.upper()}" if m != "cmac" else "DES-CBC", lambda i: rb(r, 8), ml)
    small("des3", lambda i, k, m: f"DES-EDE3-{m.upper()}" if m != "ecb" else "DES-EDE3", lambda i: rb(r, 24), ml)
    small("des2", lambda i, k, m: f"DES-EDE-{m.upper()}" if m != "ecb" else "DES-EDE", lambda i: rb(r, 16),
          [("ecb", BLK8), ("cbc", BLK8), ("cfb", LENS[:45]), ("ofb", LENS[:45])])
    # RC2: key 1..128 octets, effective bits 1..1024
    rc2ml = [("ecb", BLK8), ("cbc", BLK8), ("cfb", LENS[:45]), ("ofb", LENS[:45])]
    rc2_bits = [40, 64, 128, 1024, 56, 8, 1, 700, 32, 120, 1000, 512]
    rc2_klen = [5, 8, 16, 128, 7, 1, 2, 90, 4, 15, 100, 64]
    small("rc2", lambda i, k, m: f"RC2-{m.upper()}", lambda i: rb(r, rc2_klen[i % 12]), rc2ml,
          lambda i, k: (f"bits={rc2_bits[i % 12]}", [("keylen", "u", len(k)), ("keybits", "u", rc2_bits[i % 12])]))
    # RC5: 8, 12, 16 rounds, key lengths
    rc5ml = [("ecb", BLK8), ("cbc", BLK8), ("cfb", LENS[:45]), ("ofb", LENS[:45])]
    rc5_rounds = [8, 12, 16]
    rc5_klen = [16, 5, 1, 32, 255, 7, 24, 128, 10]
    small("rc5", lambda i, k, m: f"RC5-{m.upper()}", lambda i: rb(r, rc5_klen[i % 9]), rc5ml,
          lambda i, k: (f"rounds={rc5_rounds[i % 3]}", [("keylen", "u", len(k)), ("rounds", "u", rc5_rounds[i % 3])]))
    # CAST5: key 5..16 octets
    cast_klen = [16, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
    small("cast5", lambda i, k, m: f"CAST5-{m.upper()}", lambda i: rb(r, cast_klen[i % 12]), rc5ml,
          lambda i, k: ("", [("keylen", "u", len(k))]))
    print("skipped (not in this OpenSSL build):", sorted(skipped))
    write(
        "ossl_sym_cipher.tsv",
        COMMON + [
            "cipher|mode|key|iv|param|aadlen|taglen|len|pseed|output|tag (hex where not a number); the input is pat(pseed, len), the AAD pat(pseed + 500000, aadlen).",
            "modes: ecb cbc cfb cfb8 cfb1 ofb ctr (whole 128-bit counter, big-endian) gcm ccm ocb siv (param = AD string lengths, output body, tag = synthetic IV)",
            "cmac (output = the tag, taglen its length) cts (param CS1/CS2/CS3) wrap wrappad (output = the wrapped key) cfb1bits (param = bit count; only those bits compare).",
            "param: rc2 effective key bits, rc5 rounds, cts variant; ciphers camellia aria aes seed des des3 (3-key) des2 (2-key) rc2 rc5 cast5.",
        ],
        rows,
    )


HASHES = {  # name used in the table: (EVP name, block length for HMAC key sizes, hashlib name or None)
    "md4": ("MD4", 64, None), "md5": ("MD5", 64, "md5"), "sha1": ("SHA1", 64, "sha1"),
    "sha224": ("SHA2-224", 64, "sha224"), "sha256": ("SHA2-256", 64, "sha256"), "sha384": ("SHA2-384", 128, "sha384"),
    "sha512": ("SHA2-512", 128, "sha512"), "sha512-224": ("SHA2-512/224", 128, "sha512_224"),
    "sha512-256": ("SHA2-512/256", 128, "sha512_256"), "sha3-224": ("SHA3-224", 144, "sha3_224"),
    "sha3-256": ("SHA3-256", 136, "sha3_256"), "sha3-384": ("SHA3-384", 104, "sha3_384"), "sha3-512": ("SHA3-512", 72, "sha3_512"),
}
HLENS = sorted(set(list(range(0, 130)) + list(range(133, 300, 9)) + [x + d for x in (64, 72, 104, 128, 136, 144, 168, 256, 512, 1024, 4096) for d in (-1, 0, 1)]
                   + [1000, 10000, 100000, 1000003]))
XOF_OUT = [0, 1, 7, 16, 32, 64, 100, 135, 136, 137, 167, 168, 169, 200, 336, 500, 1000, 4097]


def gen_hashes():
    r = random.Random(1102)
    rows = []
    s = 5000
    for name, (evp, blk, hl) in HASHES.items():
        for ln in HLENS:
            s += 1
            data = pat(s, ln)
            d = digest(evp, data)
            if hl:
                assert hashlib.new(hl, data).digest() == d, (name, ln, "hashlib disagrees with OpenSSL")
            rows.append(("hash", name, ln, s, "", hx(d)))
    for name, evp in (("shake128", "SHAKE-128"), ("shake256", "SHAKE-256")):
        for ln in HLENS[:200:3] + [1000, 1023, 1024, 1025, 100000]:
            for ol in XOF_OUT[(ln % 5)::5][:3] if ln > 60 else XOF_OUT[::2]:
                s += 1
                data = pat(s, ln)
                d = digest(evp, data, ol)
                assert getattr(hashlib, "shake_" + name[5:])(data).digest(ol) == d
                rows.append(("hash", name, ln, s, ol, hx(d)))
    # BLAKE2 through OpenSSL's BLAKE2BMAC/BLAKE2SMAC (key, outlen) and Python's hashlib (third implementation)
    for algo, mx, bl in (("b", 64, 128), ("s", 32, 64)):
        macn = "BLAKE2BMAC" if algo == "b" else "BLAKE2SMAC"
        outs = [1, 16, 20, 32, 33, 48, 64] if algo == "b" else [1, 16, 20, 28, 32]
        keys = [0, 1, 16, 32, 64] if algo == "b" else [0, 1, 16, 31, 32]
        for ln in [0, 1, 2, 63, 64, 65, 127, 128, 129, 200, 255, 256, 257, 1000, 4096]:
            for i, ol in enumerate(outs):
                kl = keys[(i + ln) % len(keys)]
                s += 1
                data = pat(s, ln)
                key = pat(s + 3, kl)
                hl = (hashlib.blake2b if algo == "b" else hashlib.blake2s)(data, digest_size=ol, key=key).digest()
                prm = [("size", "u", ol)]
                o = mac(macn, key, data, prm) if kl else None
                if o is not None:
                    assert o == hl, (algo, ol, kl, ln)
                rows.append(("blake2" + algo, kl, ol, ln, s, hx(hl)))
    write("ossl_sym_hash.tsv", COMMON + [
        "hash|alg|len|pseed|xoflen|digest : the input is pat(pseed, len); OpenSSL's EVP_MD (default and legacy providers), and where the Python standard library has the algorithm hashlib was asserted equal while generating.",
        "blake2b|blake2s|keylen|outlen|len|pseed|digest : key = pat(pseed + 3, keylen); OpenSSL BLAKE2BMAC/BLAKE2SMAC when keyed (an unkeyed digest of any size from hashlib, which OpenSSL has only for 512 and 256 bits).",
        "md2: this OpenSSL 3.5.6 has no MD2 (not in the legacy provider), so MD2 has no oracle here.",
    ], rows)


def gen_macs():
    rows = []
    s = 20000
    for name, (evp, blk, hl) in HASHES.items():
        for kl in sorted({0, 1, blk - 1, blk, blk + 1, 2 * blk, 200}):
            for ml in (0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 200, 1000):
                s += 1
                key, msg = pat(s + 1, kl), pat(s, ml)
                m = mac("HMAC", key, msg, [("digest", "s", evp)])
                if hl:
                    assert pyhmac.new(key, msg, hl).digest() == m, (name, kl, ml)
                rows.append(("hmac", name, kl, ml, s, "", hx(m)))
    # KMAC128/256 (SP 800-185): custom string, output length, XOF flag
    for var, evp, rate in ((128, "KMAC128", 168), (256, "KMAC256", 136)):
        i = 0
        for kl in (4, 16, 32, 100, 200):
            for cl in (0, 1, 5, 100, rate):
                for ol in (1, 16, 32, 64, 100, 200, 1000):
                    for ml in ((0, 1, 10, 167, 168, 169, 500) if i % 3 == 0 else (3, rate - 1, rate + 1)):
                        i += 1
                        if i % 4 != 0:
                            continue
                        for xof in (0, 1):
                            s += 1
                            key, cust, msg = pat(s + 1, kl), pat(s + 2, cl), pat(s, ml)
                            m = mac(evp, key, msg, [("size", "u", ol), ("custom", "o", cust), ("xof", "u", xof)], outlen=ol)
                            rows.append(("kmac", var, kl, ml, s, f"{cl},{ol},{xof}", hx(m)))
    # Poly1305 (the key is 32 octets; r is clamped by the algorithm)
    for ml in list(range(0, 131)) + [255, 256, 257, 1000, 4096]:
        s += 1
        key, msg = pat(s + 1, 32), pat(s, ml)
        rows.append(("poly1305", "", 32, ml, s, "", hx(mac("POLY1305", key, msg))))
    # GMAC: AES-GCM with an empty plaintext; OpenSSL gives the full 16 octets, shorter tags are the prefix
    for i, ml in enumerate(list(range(0, 70)) + [100, 255, 1000]):
        s += 1
        klen = (16, 24, 32)[i % 3]
        ivl = (12, 12, 1, 8, 16, 60)[i % 6]
        key, iv, aad = pat(s + 1, klen), pat(s + 2, ivl), pat(s, ml)
        t = mac("GMAC", key, aad, [("cipher", "s", f"AES-{klen * 8}-GCM"), ("iv", "o", iv)])
        rows.append(("gmac", "", klen, ml, s, str(ivl), hx(t)))
    write("ossl_sym_mac.tsv", COMMON + [
        "hmac|hash|keylen|msglen|pseed||mac : key = pat(pseed + 1, keylen), message = pat(pseed, msglen); Python hmac asserted equal where hashlib has the hash.",
        "kmac|variant|keylen|msglen|pseed|customlen,outlen,xof|mac : key = pat(pseed + 1, keylen), custom = pat(pseed + 2, customlen), message = pat(pseed, msglen); xof=1 is KMACXOF (outlen not encoded).",
        "poly1305||keylen|msglen|pseed||tag : key = pat(pseed + 1, 32).  gmac||keylen|aadlen|pseed|ivlen|tag : key = pat(pseed + 1, keylen), iv = pat(pseed + 2, ivlen), aad = pat(pseed, aadlen); the 16-octet tag.",
    ], rows)


def gen_crc():
    rows = []
    s = 30000
    for ln in list(range(0, 80)) + [127, 128, 129, 255, 256, 1000, 4096, 100000, 1000003]:
        s += 1
        data = pat(s, ln)
        rows.append(("crc32", ln, s, format(zlib.crc32(data), "08x")))
    write("ossl_sym_crc.tsv", COMMON[:1] + [
        "crc32|len|pseed|crc : zlib.crc32 of pat(pseed, len) (Python's zlib, not OpenSSL: OpenSSL has no CRC-32).",
    ], rows)


KDF_HASHES = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha512-224", "sha512-256", "sha3-224", "sha3-256", "sha3-384", "sha3-512"]


def gen_kdfs():
    rows = []
    s = [40000]

    def sd():
        s[0] += 1
        return s[0]

    def req(name, out, prm):
        o = kdf(name, out, prm)
        assert o is not None, (name, out, [(a, b) for a, b, c in prm])
        return o

    # PBKDF2 (RFC 8018): every hash, password and salt lengths around the block sizes, small iteration counts
    for hi, hn in enumerate(KDF_HASHES):
        for i, (pl, sl, it, ol) in enumerate([(0, 0, 1, 20), (1, 1, 1, 1), (8, 8, 2, 16), (16, 16, 3, 33), (63, 20, 4, 64), (64, 24, 5, 100),
                                               (65, 32, 10, 200), (129, 64, 100, 32), (200, 5, 1000, 48), (11, 17, 4096, 31)]):
            q = sd()
            pw, salt = pat(q, pl), pat(q + 1, sl)
            o = req("PBKDF2", ol, [("pass", "o", pw), ("salt", "o", salt), ("iter", "u", it), ("digest", "s", HASHES[hn][0]), ("pkcs5", "u", 1)])
            if hn in ("sha1", "sha256", "sha512", "sha224", "sha384", "md5") and it <= 1000:
                assert hashlib.pbkdf2_hmac(HASHES[hn][2], pw, salt, it, ol) == o
            rows.append(("pbkdf2", hn, pl, sl, it, ol, q, hx(o)))
    # HKDF (RFC 5869): the three modes of OpenSSL
    for hn in KDF_HASHES:
        hl = len(digest(HASHES[hn][0], b""))
        for i, (kl, sl, il, ol) in enumerate([(0, 0, 0, 1), (1, 1, 1, hl), (22, 13, 10, 42), (32, 0, 5, 255), (100, 200, 100, 3 * hl + 1), (16, 64, 0, 255 * hl if hn in ("sha1", "sha256", "sha512") else 20 * hl)]):
            q = sd()
            key, salt, info = pat(q, kl), pat(q + 1, sl), pat(q + 2, il)
            for mode in ("EXTRACT_AND_EXPAND", "EXTRACT_ONLY", "EXPAND_ONLY"):
                o_len = hl if mode == "EXTRACT_ONLY" else ol
                if mode == "EXPAND_ONLY" and kl == 0:
                    continue
                prm = [("key", "o", key), ("salt", "o", salt), ("info", "o", info), ("digest", "s", HASHES[hn][0]), ("mode", "s", mode)]
                o = req("HKDF", o_len, prm)
                rows.append(("hkdf", hn, kl, sl, il, f"{mode}:{o_len}", q, hx(o)))
    # TLS 1.x PRF: P_SHA256/384/512 (and the SHA-1 and MD5+SHA-1 PRFs of TLS 1.0/1.1); the seed is label || seed
    for hn in ("sha256", "sha384", "sha512", "sha1", "sha224", "md5", "md5-sha1"):
        evp = "MD5-SHA1" if hn == "md5-sha1" else HASHES[hn][0]
        for i, (sl, ll, dl, ol) in enumerate([(1, 6, 0, 12), (2, 13, 32, 48), (32, 15, 64, 100), (48, 20, 64, 104), (47, 5, 1, 1), (100, 30, 7, 300), (0, 3, 3, 16)]):
            q = sd()
            sec, label, seed = pat(q, sl), pat(q + 1, ll), pat(q + 2, dl)
            o = kdf("TLS1-PRF", ol, [("digest", "s", evp), ("secret", "o", sec), ("seed", "o", label + seed)])
            if o is None:
                continue
            rows.append(("tlsprf", hn, sl, ll, dl, ol, q, hx(o)))
    # SP 800-56C one-step (SSKDF): hash, HMAC, KMAC128/256; X9.42 Concat gives the same bytes as the hash one-step
    for hn in KDF_HASHES:
        hl = len(digest(HASHES[hn][0], b""))
        for i, (zl, il, ol) in enumerate([(1, 0, 1), (16, 4, hl), (32, 20, hl + 1), (48, 100, 3 * hl), (200, 1, 200)]):
            q = sd()
            z, info = pat(q, zl), pat(q + 1, il)
            o = req("SSKDF", ol, [("digest", "s", HASHES[hn][0]), ("key", "o", z), ("info", "o", info)])
            rows.append(("sshash", hn, zl, 0, il, ol, q, hx(o)))
            for sl in (0, 7, 64, 129):
                salt = pat(q + 2, sl)
                prm = [("mac", "s", "HMAC"), ("digest", "s", HASHES[hn][0]), ("key", "o", z), ("info", "o", info)] + ([("salt", "o", salt)] if sl else [])
                o = req("SSKDF", ol, prm)
                rows.append(("sshmac", hn, zl, sl, il, ol, q, hx(o)))
    for var, mac_ in ((128, "KMAC128"), (256, "KMAC256")):
        for i, (zl, sl, il, ol, bl) in enumerate([(16, 0, 0, 32, 32), (16, 16, 4, 64, 64), (32, 20, 33, 100, 32), (40, 164, 1, 200, 200), (8, 5, 9, 17, 17), (20, 100, 0, 1, 1), (33, 131, 17, 168, 1), (33, 133, 17, 169, 1)]):
            q = sd()
            z, salt, info = pat(q, zl), pat(q + 1, sl), pat(q + 2, il)
            prm = [("mac", "s", mac_), ("key", "o", z), ("info", "o", info)] + ([("salt", "o", salt)] if sl else [])
            o = kdf("SSKDF", ol, prm)
            if o is None:
                continue
            rows.append(("sskmac", var, zl, sl, il, ol, q, hx(o)))
    # SP 800-108 KBKDF: counter and feedback, HMAC (digests) and CMAC (AES); r, use-l, use-separator
    for hn in ("sha1", "sha256", "sha384", "sha512", "sha3-256", "sha512-256"):
        hl = len(digest(HASHES[hn][0], b""))
        for mode in ("COUNTER", "FEEDBACK"):
            for i, (kl, ll, cl, ol, r_, ul, us, ivl) in enumerate([(16, 5, 0, hl, 32, 1, 1, 0), (32, 0, 10, 2 * hl + 3, 8, 1, 1, hl), (hl, 12, 33, 100, 16, 0, 1, hl),
                                                                  (20, 3, 3, 1, 24, 1, 0, 0), (64, 17, 17, 255, 32, 0, 0, hl), (1, 0, 0, hl, 32, 1, 1, 0)]):
                q = sd()
                key, label, ctxt, iv = pat(q, kl), pat(q + 1, ll), pat(q + 2, cl), pat(q + 3, ivl)
                prm = [("mode", "s", mode), ("mac", "s", "HMAC"), ("digest", "s", HASHES[hn][0]), ("key", "o", key), ("salt", "o", label), ("info", "o", ctxt),
                       ("r", "u", r_), ("use-l", "u", ul), ("use-separator", "u", us)] + ([("seed", "o", iv)] if mode == "FEEDBACK" and ivl else [])
                o = kdf("KBKDF", ol, prm)
                if o is None:
                    continue
                rows.append(("kbkdf", hn + "/" + mode.lower(), kl, ll, cl, f"{ol},{r_},{ul},{us},{ivl}", q, hx(o)))
    for klen in (16, 24, 32):
        for mode in ("COUNTER", "FEEDBACK"):
            for i, (ll, cl, ol, r_, ul, us, ivl) in enumerate([(5, 0, 16, 32, 1, 1, 0), (0, 10, 40, 8, 1, 1, 16), (12, 33, 100, 16, 0, 1, 16), (3, 3, 1, 24, 1, 0, 0)]):
                q = sd()
                key, label, ctxt, iv = pat(q, klen), pat(q + 1, ll), pat(q + 2, cl), pat(q + 3, ivl)
                prm = [("mode", "s", mode), ("mac", "s", "CMAC"), ("cipher", "s", f"AES-{klen * 8}-CBC"), ("key", "o", key), ("salt", "o", label), ("info", "o", ctxt),
                       ("r", "u", r_), ("use-l", "u", ul), ("use-separator", "u", us)] + ([("seed", "o", iv)] if mode == "FEEDBACK" and ivl else [])
                o = kdf("KBKDF", ol, prm)
                if o is None:
                    continue
                rows.append(("kbkdf", f"cmac-aes{klen * 8}/" + mode.lower(), klen, ll, cl, f"{ol},{r_},{ul},{us},{ivl}", q, hx(o)))
    # SSH key derivation (RFC 4253 section 7.2): every key letter, every hash
    for hn in ("sha1", "sha224", "sha256", "sha384", "sha512"):
        hl = len(digest(HASHES[hn][0], b""))
        for letter in "ABCDEF":
            for i, (kl, ol) in enumerate([(33, 16), (32, hl), (65, 2 * hl + 5), (4, 1), (130, 300)]):
                q = sd()
                k, hh, sid = pat(q, kl), pat(q + 1, hl), pat(q + 2, hl if i % 2 else 32)
                o = req("SSHKDF", ol, [("digest", "s", HASHES[hn][0]), ("key", "o", k), ("xcghash", "o", hh), ("session_id", "o", sid), ("type", "s", letter)])
                rows.append(("sshkdf", hn, kl, hl, len(sid), f"{letter}:{ol}", q, hx(o)))
    # Kerberos DR (RFC 3961 section 5.1; KRB5KDF) for AES, Camellia and Triple DES, and n-fold through the constant
    for cname, evp, kl, ol in (("aes128", "AES-128-CBC", 16, 16), ("aes256", "AES-256-CBC", 32, 32), ("camellia128", "CAMELLIA-128-CBC", 16, 16),
                               ("camellia256", "CAMELLIA-256-CBC", 32, 32), ("des3", "DES-EDE3-CBC", 24, 21), ("aes128", "AES-128-CBC", 16, 40)):
        bl = 8 if cname == "des3" else 16
        for cl in (1, 2, 5, bl - 1, bl):
            q = sd()
            key, const = pat(q, kl), pat(q + 1, cl)
            o = kdf("KRB5KDF", ol, [("cipher", "s", evp), ("key", "o", key), ("constant", "o", const)])
            if o is None:
                continue
            rows.append(("krb5dr", cname, kl, cl, 0, ol, q, hx(o)))
    # RFC 6803 KDF-FEEDBACK-CMAC (Camellia Kerberos) is SP 800-108 feedback with CMAC, a zero IV, r = 32, [L]_32 and the 0 separator
    for kl, bits in ((16, 128), (32, 256), (16, 256), (32, 128)):
        for cl in (1, 5, 8, 16, 21):
            q = sd()
            key, const = pat(q, kl), pat(q + 1, cl)
            o = req("KBKDF", bits // 8, [("mode", "s", "FEEDBACK"), ("mac", "s", "CMAC"), ("cipher", "s", f"CAMELLIA-{kl * 8}-CBC"), ("key", "o", key), ("salt", "o", const),
                                         ("info", "o", b""), ("seed", "o", bytes(16)), ("r", "u", 32), ("use-l", "u", 1), ("use-separator", "u", 1)])
            rows.append(("krb6803", f"camellia{kl * 8}", kl, cl, 0, bits, q, hx(o)))
    # scrypt (RFC 7914)
    for i, (pl, sl, n_, r_, p_, ol) in enumerate([(0, 0, 2, 1, 1, 16), (8, 16, 16, 1, 1, 64), (5, 4, 16, 8, 1, 33), (20, 20, 64, 2, 2, 100),
                                                   (3, 9, 1024, 8, 1, 64), (40, 40, 4, 1, 4, 1), (16, 16, 32, 3, 3, 200), (7, 7, 2, 16, 1, 32), (10, 10, 128, 1, 7, 20)]):
        q = sd()
        pw, salt = pat(q, pl), pat(q + 1, sl)
        o = req("SCRYPT", ol, [("pass", "o", pw), ("salt", "o", salt), ("n", "u", n_), ("r", "u", r_), ("p", "u", p_), ("maxmem_bytes", "u", 1 << 30)])
        if hasattr(hashlib, "scrypt"):
            assert hashlib.scrypt(pw, salt=salt, n=n_, r=r_, p=p_, dklen=ol, maxmem=1 << 30) == o
        rows.append(("scrypt", "", pl, sl, n_, f"{r_},{p_},{ol}", q, hx(o)))
    # Argon2 (RFC 9106): d, i, id; secret and associated data; lanes; memory in KiB
    for var in ("ARGON2D", "ARGON2I", "ARGON2ID"):
        for i, (pl, sl, secl, adl, t_, m_, p_, ol) in enumerate([(0, 8, 0, 0, 1, 8, 1, 4), (8, 16, 0, 0, 1, 32, 1, 32), (32, 16, 8, 12, 3, 32, 4, 32), (9, 8, 0, 5, 2, 64, 2, 100),
                                                                 (64, 32, 32, 32, 4, 128, 8, 64), (1, 8, 3, 0, 1, 16, 2, 7), (16, 16, 0, 0, 2, 19, 1, 16), (5, 9, 1, 1, 1, 24, 3, 33)]):
            q = sd()
            pw, salt, sec, ad = pat(q, pl), pat(q + 1, sl), pat(q + 2, secl), pat(q + 3, adl)
            prm = [("pass", "o", pw), ("salt", "o", salt), ("iter", "u", t_), ("memcost", "u", m_), ("lanes", "u", p_), ("threads", "u", 1), ("version", "u", 0x13)]
            if secl:
                prm.append(("secret", "o", sec))
            if adl:
                prm.append(("ad", "o", ad))
            o = kdf(var, ol, prm)
            if o is None:
                continue
            rows.append(("argon2", var[6:].lower(), pl, sl, secl, f"{adl},{t_},{m_},{p_},{ol}", q, hx(o)))
    # PKCS #12 key derivation (RFC 7292 appendix B.2): ids 1 (key), 2 (IV), 3 (MAC); the password is the BMPString bytes
    for hn in ("sha1", "sha224", "sha256", "sha384", "sha512", "md5"):
        for pid in (1, 2, 3):
            for i, (pl, sl, it, ol) in enumerate([(2, 8, 1, 24), (0, 8, 2, 8), (14, 20, 10, 64), (62, 9, 3, 100), (130, 65, 1, 7), (4, 129, 5, 200)]):
                q = sd()
                pw, salt = pat(q, pl), pat(q + 1, sl)
                o = kdf("PKCS12KDF", ol, [("digest", "s", HASHES[hn][0]), ("pass", "o", pw), ("salt", "o", salt), ("iter", "u", it), ("id", "u", pid)])
                if o is None:
                    continue
                rows.append(("pkcs12", hn, pl, sl, it, f"{pid}:{ol}", q, hx(o)))
    write("ossl_sym_kdf.tsv", COMMON + [
        "kind|variant|a|b|c|param|pseed|output (hex). Inputs are pat(pseed, a), pat(pseed + 1, b), pat(pseed + 2, c), pat(pseed + 3, ...) in the order the Rust reader of each kind documents.",
        "(sskmac: OpenSSL's one-step KMAC makes one KMAC call of the whole output length, the 'efficient' form of SP 800-56C 4.1: block_len = outlen.) kinds: pbkdf2 hkdf tlsprf sshash sshmac sskmac kbkdf sshkdf krb5dr scrypt argon2 pkcs12. Python hashlib asserted equal for PBKDF2 and scrypt while generating; (X942KDF-CONCAT is OpenSSL's alias of X963KDF, H(Z || counter || info), not the one-step order).",
        "Not here: X963KDF and X942KDF-ASN1 (cryptokit has neither), TLS13-KDF (not this crate's), PBKDF1 (not in OpenSSL), and ikeprf (no OpenSSL KDF).",
    ], rows)


def rc4_reference(key, n, drop=0):
    """A plain Python RC4 (the textbook key schedule and generator), asserted equal to OpenSSL's below. Not a source of
    constants: RFC 6229, the published vectors of the Rust tests, tests RC4 and does not define it."""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for _ in range(drop + n):
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(s[(s[i] + s[j]) & 255])
    return bytes(out[drop:])


def gen_rc4():
    """RC4 (OpenSSL legacy provider `RC4`), keys of 1 to 256 octets and the discard of RC4-drop[n]."""
    r = random.Random(1201)
    rows = []
    q = [3000]
    lens = [1, 2, 15, 16, 17, 100, 255, 256, 257, 513, 0, 31]

    def one(klen, drop, ln):
        key = rb(r, klen)
        q[0] += 1
        data = pat(q[0], ln)
        out, _ = cipher("RC4", key, None, bytes(drop) + data, True, prm=[("keylen", "u", klen)])
        assert out is not None
        out = out[drop:]
        assert out == bytes(a ^ b for a, b in zip(data, rc4_reference(key, ln, drop))), (klen, drop, ln)
        rows.append((klen, hx(key), drop, ln, q[0], hx(out)))

    for klen in range(1, 257):
        one(klen, 0, lens[klen % len(lens)])
    for drop in (1, 255, 256, 768, 1536, 3072, 4096):
        for klen in (1, 5, 7, 8, 16, 32, 100, 256):
            one(klen, drop, lens[(klen + drop) % len(lens)])
    write("ossl_sym_rc4.tsv", COMMON + [
        "klen|key (hex)|drop|len|pseed|output (hex): data = pat(pseed, len) is XORed with the RC4 keystream from octet `drop` (RC4-drop[drop]) to `drop + len`.",
        "Keys are random (Random(1201)); every row was asserted equal to a plain Python RC4 (`rc4_reference`) while generating. RFC 6229 vectors are not here: they are tests/data/rfc6229_rc4.tsv.",
    ], rows)


def oid_content(dotted):
    """The value octets of a DER OBJECT IDENTIFIER (base-128 subidentifiers, the first two arcs merged)."""
    a = [int(x) for x in dotted.split(".")]
    out = bytearray([a[0] * 40 + a[1]]) if a[0] * 40 + a[1] < 128 else bytearray()
    first = a[0] * 40 + a[1]
    vals = ([] if out else [first]) + a[2:]
    for v in vals:
        t = [v & 0x7F]
        v >>= 7
        while v:
            t.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(t))
    return bytes(out)


def der_tlv(tag, content):
    n = len(content)
    if n < 128:
        ln = bytes([n])
    else:
        lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(lb)]) + lb
    return bytes([tag]) + ln + content


def x942_other_info(oid, counter, a=None, b=None, pub=None, priv=None):
    """DER of the X9.42 OtherInfo, RFC 2631 section 2.1.2 (explicit tags [0] partyA, [2] suppPub; [1] and [3] as OpenSSL)."""
    body = der_tlv(0x30, der_tlv(6, oid) + der_tlv(4, counter.to_bytes(4, "big")))
    for tag, v in ((0xA0, a), (0xA1, b), (0xA2, pub), (0xA3, priv)):
        if v is not None:
            body += der_tlv(tag, der_tlv(4, v))
    return der_tlv(0x30, body)


def gen_x9kdf():
    """ANSI X9.63 (OpenSSL X963KDF), X942KDF-CONCAT (an alias of it) and X942KDF-ASN1; each row also asserted equal to hashlib."""
    rows = []
    q = [60000]

    def sd():
        q[0] += 1
        return q[0]

    hashlib_name = {h: HASHES[h][2] for h in KDF_HASHES}
    for hn in KDF_HASHES:
        hl = len(digest(HASHES[hn][0], b""))
        for zl, il, ol in [(1, 0, 1), (16, 4, hl), (32, 20, hl + 1), (48, 100, 3 * hl), (200, 1, 200), (14, 64, 7), (32, 129, 2 * hl + 5)]:
            n = sd()
            z, info = pat(n, zl), pat(n + 1, il)
            o = kdf("X963KDF", ol, [("digest", "s", HASHES[hn][0]), ("key", "o", z), ("info", "o", info)])
            assert o is not None, ("X963KDF", hn, zl, il, ol)
            want = b""
            c = 1
            while len(want) < ol:
                want += hashlib.new(hashlib_name[hn], z + c.to_bytes(4, "big") + info).digest()
                c += 1
            assert want[:ol] == o
            rows.append(("x963", hn, zl, il, ol, n, hx(o)))
            if zl >= 16:
                o2 = kdf("X942KDF-CONCAT", ol, [("digest", "s", HASHES[hn][0]), ("key", "o", z), ("info", "o", info)])
                assert o2 == o, "X942KDF-CONCAT is not X963KDF here"
                rows.append(("x942concat", hn, zl, il, ol, n, hx(o2)))
    # OpenSSL's X942KDF-ASN1 knows only the four key-wrap algorithms of RFC 3565 section 2.3.2 (id-aes128-wrap, id-aes192-wrap, id-aes256-wrap)
    # and RFC 3370 section 4.3.1 (id-alg-CMS3DESwrap); it refuses any other object identifier, so those are tested without it
    oids = ["2.16.840.1.101.3.4.1.5", "2.16.840.1.101.3.4.1.25", "2.16.840.1.101.3.4.1.45", "1.2.840.113549.1.9.16.3.6"]
    # (zz length, oid index, partyA len or -1, partyB len or -1, suppPub: bits of out or -1 or explicit length, suppPriv len or -1, out)
    shapes = [
        (1, 0, -1, -1, 0, -1, 16), (16, 0, 64, -1, 0, -1, 16), (32, 2, 64, -1, 0, -1, 32), (128, 3, 64, -1, 0, -1, 24), (32, 1, 0, -1, 0, -1, 24),
        (32, 3, 1, -1, 0, -1, 40), (32, 1, 127, -1, 0, -1, 10), (32, 0, 128, -1, 0, -1, 7), (48, 2, 300, -1, 0, -1, 33), (20, 0, 65536, -1, 0, -1, 20),
        (32, 0, 64, -1, -1, -1, 16), (32, 2, -1, -1, -1, -1, 100), (32, 0, 64, 17, 0, -1, 48), (32, 0, 64, 0, 0, 9, 64), (32, 3, -1, 128, 0, 200, 21),
        (32, 0, 64, -1, 9, -1, 16), (32, 0, 64, -1, 130, -1, 16),
    ]
    for hn in ("sha1", "sha224", "sha256", "sha384", "sha512", "sha512-256", "sha3-256", "md5"):
        hl = len(digest(HASHES[hn][0], b""))
        for k, (zzl, oi, al, bl, pl, vl, ol) in enumerate(shapes):
            if hn not in ("sha1", "sha256") and k >= 10 and k % 2:
                continue
            n = sd()
            zz = pat(n, zzl)
            # OpenSSL cannot express an empty field: a zero-length partyu-info, partyv-info or supp-privinfo is left out
            a = pat(n + 1, al) if al > 0 else None
            b = pat(n + 2, bl) if bl > 0 else None
            v = pat(n + 3, vl) if vl > 0 else None
            pub = None
            if pl == 0:
                pub = (8 * ol).to_bytes(4, "big")
            elif pl > 0:
                pub = pat(n + 4, pl)
            prm = [("digest", "s", HASHES[hn][0]), ("key", "o", zz), ("cekalg", "s", oids[oi]), ("use-keybits", "u", 0)]
            if a is not None:
                prm.append(("partyu-info", "o", a))
            if b is not None:
                prm.append(("partyv-info", "o", b))
            if pub is not None:
                prm.append(("supp-pubinfo", "o", pub))
            if v is not None:
                prm.append(("supp-privinfo", "o", v))
            o = kdf("X942KDF-ASN1", ol, prm)
            assert o is not None, ("X942KDF-ASN1", hn, k)
            want = b""
            c = 1
            while len(want) < ol:
                want += hashlib.new(hashlib_name[hn], zz + x942_other_info(oid_content(oids[oi]), c, a, b, pub, v)).digest()
                c += 1
            assert want[:ol] == o, ("hashlib", hn, k)
            rows.append(("x942asn1", hn, zzl, oi, f"{al},{bl},{pl},{vl}", ol, n, hx(oid_content(oids[oi])), hx(o)))
    write("ossl_x9kdf.tsv", COMMON + [
        "x963 and x942concat rows: kind|hash|zlen|infolen|outlen|pseed|output. z = pat(pseed, zlen), info = pat(pseed + 1, infolen). x942concat is OpenSSL's X942KDF-CONCAT, the same bytes as x963 (asserted).",
        "x942asn1 rows: kind|hash|zzlen|oidindex|alen,blen,publen,privlen|outlen|pseed|oid value octets (hex)|output. zz = pat(pseed, zzlen); partyAInfo = pat(pseed + 1, alen), partyBInfo = pat(pseed + 2, blen), suppPrivInfo = pat(pseed + 3, privlen),",
        "suppPubInfo = the 32-bit big-endian bit count of outlen when publen = 0, pat(pseed + 4, publen) when publen > 0, absent when publen = -1; a length of 0 or -1 means the field is absent (OpenSSL leaves out an empty one; use-keybits is off, so OpenSSL's table of key-wrap lengths is not used).",
        "Every row is also asserted equal to Python hashlib over a DER encoding written in this script (x942_other_info), from RFC 2631 section 2.1.2 for [0] and [2] and from OpenSSL's own output for [1] and [3].",
    ], rows)


def des_key7(k):
    """MS-NLMP section 6 key expansion: 56 key bits spread over eight octets, 7 bits each in the high bits (parity ignored by DES)."""
    v = int.from_bytes(k, "big")
    return bytes(((v >> (49 - 7 * i)) & 0x7F) << 1 for i in range(8))


def gen_ntlm():
    rows = []
    r = random.Random(1103)
    pw_pool = ["", "a", "Password", "Passw0rd!", "SecREt", "p\u00e4ssw\u00f6rd", "\u65e5\u672c\u8a9e", "\u00dfstra\u00dfe", "emoji\U0001F600", "x" * 40, "\u0130stanbul", "caf\u00e9 cr\u00e8me"]
    users = ["User", "user", "Administrator", "j\u00fcrgen", "\u00fcber", "", "A"]
    domains = ["Domain", "", "WORKGROUP", "d\u00f6main", "EXAMPLE.COM"]
    for pw in pw_pool:
        nt = digest("MD4", pw.encode("utf-16-le"))
        rows.append(("nt", hx(pw.encode()), "", "", hx(nt)))
        for u in users[:4]:
            for d in domains[:3]:
                ident = (u.upper() + d).encode("utf-16-le")
                rows.append(("ntv2", hx(pw.encode()), hx(u.encode()), hx(d.encode()), hx(mac("HMAC", nt, ident, [("digest", "s", "MD5")]))))
    # LM hash: upper-cased OEM password, padded to 14, two DES halves of "KGS!@#$%"
    for pw in ["", "a", "PASSWORD", "password", "Pass1", "12345678901234", "SecREt01", "abcdefg", "abcdefgh", "!@#$%^&*()_+"]:
        oem = pw.encode()
        padded = oem.upper().ljust(14, b"\0")
        out = b""
        for half in (padded[:7], padded[7:]):
            o, _ = cipher("DES-ECB", des_key7(half), None, b"KGS!@#$%", True)
            out += o
        rows.append(("lm", hx(oem), "", "", hx(out)))
    # DES(K, D) with a 7-octet key and DESL with 16 octets (third key padded with five zeros)
    for i in range(30):
        k7, d = rb(r, 7), rb(r, 8)
        o, _ = cipher("DES-ECB", des_key7(k7), None, d, True)
        rows.append(("des7", hx(k7), hx(d), "", hx(o)))
        k16 = rb(r, 16)
        padded = k16 + bytes(5)
        out = b"".join(cipher("DES-ECB", des_key7(padded[j:j + 7]), None, d, True)[0] for j in (0, 7, 14))
        rows.append(("desl", hx(k16), hx(d), "", hx(out)))
    write("ossl_sym_ntlm.tsv", COMMON + [
        "kind|a|b|c|output (hex). nt: a = UTF-8 password (MD4 of its UTF-16LE form via OpenSSL's legacy provider); ntv2: a, b, c = password, user, domain (UTF-8), HMAC-MD5 over UTF16LE(upper(user) || domain) keyed by the NT hash;",
        "lm: a = OEM password; des7: key (7), data (8); desl: key (16), data (8). The DES in lm, des7 and desl is OpenSSL's DES-ECB over the MS-NLMP section 6 key expansion written in this script.",
    ], rows)


if __name__ == "__main__":
    which = sys.argv[2:] or ["ciphers"]
    for w in which:
        globals()["gen_" + w]()
