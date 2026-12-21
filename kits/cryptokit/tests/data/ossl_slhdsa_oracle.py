"""OpenSSL cross-check data for SLH-DSA (FIPS 205), all twelve parameter sets. ORACLE data, see ossl_common.py.

    OPENSSL=openssl python ossl_slhdsa_oracle.py          # writes ossl_slhdsa.tsv
    OPENSSL=openssl python ossl_slhdsa_oracle.py back DIR # verifies cryptokit's signatures (written by
                                                              # `CRYPTOKIT_XCHECK_DIR=DIR cargo test --all-features
                                                              #  --test crosscheck_emit -- --ignored`) with OpenSSL

OpenSSL 3.5 keys from the seed `SK.seed || SK.prf || PK.seed` (`-pkeyopt hexseed:`); signing is Algorithm 22 (pure, context
string via `context-string:`), deterministic with `deterministic:1`, hedged with `hextest-entropy:` (the `opt_rand`), and
`message-encoding:0` signs a caller-formatted M' (Algorithm 19 directly). OpenSSL 3.5 has no HashSLH-DSA.

Row: set, seed (3n octets), PK (2n), kind (det | hedged | internal), message (or M' for `internal`), context, opt_rand ("-"
for deterministic), signature (hex) or "sha256:<hex>" of it.
"""

import hashlib
import os
import sys

import ossl_common as C

SETS = [
    ("SLH-DSA-SHA2-128s", 16), ("SLH-DSA-SHA2-128f", 16), ("SLH-DSA-SHA2-192s", 24), ("SLH-DSA-SHA2-192f", 24),
    ("SLH-DSA-SHA2-256s", 32), ("SLH-DSA-SHA2-256f", 32), ("SLH-DSA-SHAKE-128s", 16), ("SLH-DSA-SHAKE-128f", 16),
    ("SLH-DSA-SHAKE-192s", 24), ("SLH-DSA-SHAKE-192f", 24), ("SLH-DSA-SHAKE-256s", 32), ("SLH-DSA-SHAKE-256f", 32),
]


def seed_of(i, n):
    return bytes((7 * i + 11 * j + 5) & 0xFF for j in range(3 * n))


def keygen(t, name, seed):
    t.write("k.pem", b"")
    C.run("genpkey", "-algorithm", name, "-pkeyopt", "hexseed:" + seed.hex(), "-out", t.path("k.pem"))
    C.run("pkey", "-in", t.path("k.pem"), "-pubout", "-outform", "DER", "-out", t.path("pub.der"))
    return C.spki_raw(t.read("pub.der"))


def sign(t, msg, opts):
    t.write("m.bin", msg)
    args = ["pkeyutl", "-sign", "-inkey", t.path("k.pem"), "-rawin", "-in", t.path("m.bin"), "-out", t.path("s.bin")]
    for o in opts:
        args += ["-pkeyopt", o]
    C.run(*args)
    return t.read("s.bin")


def verify(t, pub_pem, msg, sig, opts):
    t.write("m.bin", msg)
    t.write("s.bin", sig)
    args = ["pkeyutl", "-verify", "-pubin", "-inkey", pub_pem, "-rawin", "-in", t.path("m.bin"), "-sigfile", t.path("s.bin")]
    for o in opts:
        args += ["-pkeyopt", o]
    return C.run(*args, check=False).returncode == 0


def gen():
    t = C.Tmp()
    out = C.header(
        "SLH-DSA cross-check (tests/data/ossl_slhdsa_oracle.py)",
        "set, seed(3n), PK(2n), kind(det|hedged|internal), message-or-M', context, opt_rand|-, signature | sha256:digest",
    )
    for i, (name, n) in enumerate(SETS):
        seed = seed_of(i, n)
        pk = keygen(t, name, seed)
        assert len(pk) == 2 * n and pk[:n] == seed[2 * n:], "pk layout"
        cases = [
            ("det", b"abc", b"", None, True),
            ("det", b"The quick brown fox", b"context-" + bytes([i]), None, False),
            ("hedged", b"hedged message", b"ctx", bytes((31 * i + j) & 0xFF for j in range(n)), False),
            ("internal", b"\x00\x00internal M prime" + bytes(range(i)), b"", None, False),
        ]
        for kind, msg, ctx, rnd, full in cases:
            opts = []
            if kind == "internal":
                opts += ["message-encoding:0", "deterministic:1"]
            else:
                opts += ["hexcontext-string:" + ctx.hex()] if ctx else []
            if kind == "det":
                opts += ["deterministic:1"]
            if kind == "hedged":
                opts += ["hextest-entropy:" + rnd.hex()]
            sig = sign(t, msg, opts)
            sigf = sig.hex() if full else "sha256:" + hashlib.sha256(sig).hexdigest()
            out += "\t".join([name, seed.hex(), pk.hex(), kind, msg.hex(), ctx.hex(), rnd.hex() if rnd else "-", sigf]) + "\n"
            print(name, kind, len(sig), file=sys.stderr)
    C.write_tsv("ossl_slhdsa.tsv", out)


def back(d):
    """cryptokit signs (rows of DIR/slhdsa.tsv: set, seed, pk, kind, msg, ctx, rand, sig-hex), OpenSSL verifies."""
    t = C.Tmp()
    ok = bad = 0
    for line in open(os.path.join(d, "slhdsa.tsv")):
        if line.startswith("#") or not line.strip():
            continue
        name, seed, pk, kind, msg, ctx, rnd, sig = line.rstrip("\n").split("\t")
        n = dict(SETS)[name]
        keygen(t, name, bytes.fromhex(seed))
        C.run("pkey", "-in", t.path("k.pem"), "-pubout", "-out", t.path("pub.pem"))
        opts = ["message-encoding:0"] if kind == "internal" else (["hexcontext-string:" + ctx] if ctx else [])
        good = verify(t, t.path("pub.pem"), bytes.fromhex(msg), bytes.fromhex(sig), opts)
        # a one-bit change must not verify (the check is real)
        bs = bytearray(bytes.fromhex(sig))
        bs[len(bs) // 2] ^= 1
        assert not verify(t, t.path("pub.pem"), bytes.fromhex(msg), bytes(bs), opts), "oracle accepts a corrupt signature"
        print(name, kind, "OpenSSL verifies cryptokit:", good)
        ok += good
        bad += not good
    print("verified %d, failed %d" % (ok, bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "back":
        back(sys.argv[2])
    else:
        gen()
