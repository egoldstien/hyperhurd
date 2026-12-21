"""OpenSSL cross-check data for ML-KEM (FIPS 203) and ML-DSA (FIPS 204), all six parameter sets. ORACLE data, see ossl_common.py.

    OPENSSL=openssl python ossl_pq_oracle.py              # writes ossl_mlkem.tsv and ossl_mldsa.tsv
    OPENSSL=openssl python ossl_pq_oracle.py back DIR     # OpenSSL checks what cryptokit produced
                                                           # (`CRYPTOKIT_XCHECK_DIR=DIR cargo test --all-features
                                                           #  --test crosscheck_emit -- --ignored`)

ML-KEM row: set, seed d||z (64), ek, dk (the expanded key of FIPS 203 section 7.1, from `-provparam ml-kem.output_formats=priv-only`),
m (the encapsulation message, `-pkeyopt hexikme:`), ciphertext, shared secret, shared secret OpenSSL's decapsulation gives for the
ciphertext with one bit flipped (the implicit rejection value J(z || c)), the flipped octet index.

ML-DSA row: set, seed xi (32), pk, sk (priv-only), kind (det | hedged | internal | mu), message (M' for internal, mu for mu),
context, rnd ("-" for det and mu), signature. `internal` is `message-encoding:0` (Algorithm 7 over a caller-built M'), `mu` is
`mu:1` (the 64-octet external mu).
"""

import hashlib
import os
import sys

import ossl_common as C

KEM = [("ML-KEM-512", 1632), ("ML-KEM-768", 2400), ("ML-KEM-1024", 3168)]
DSA = [("ML-DSA-44", 2560, 1312), ("ML-DSA-65", 4032, 1952), ("ML-DSA-87", 4896, 2592)]


def pattern(tag, i, n):
    return bytes((tag * 29 + 17 * i + 3 * j + 1) & 0xFF for j in range(n))


def load_key(t, name, seed):
    C.run("genpkey", "-algorithm", name, "-pkeyopt", "hexseed:" + seed.hex(), "-out", t.path("k.pem"))
    C.run("pkey", "-in", t.path("k.pem"), "-pubout", "-outform", "DER", "-out", t.path("pub.der"))
    C.run("pkey", "-in", t.path("k.pem"), "-pubout", "-out", t.path("pub.pem"))
    prov = "ml-kem.output_formats=priv-only" if name.startswith("ML-KEM") else "ml-dsa.output_formats=priv-only"
    C.run("pkey", "-in", t.path("k.pem"), "-provparam", prov, "-outform", "DER", "-out", t.path("priv.der"))
    return C.spki_raw(t.read("pub.der")), t.read("priv.der")


def gen_kem():
    t = C.Tmp()
    out = C.header("ML-KEM cross-check (tests/data/ossl_pq_oracle.py)",
                   "set, seed d||z, ek, dk, m, ciphertext, shared secret, shared secret of the flipped ciphertext, flipped octet")
    for si, (name, dklen) in enumerate(KEM):
        for i in range(3):
            seed = pattern(1 + si, i, 64)
            ek, priv = load_key(t, name, seed)
            dk = priv[-dklen:]
            m = pattern(9 + si, i, 32)
            C.run("pkeyutl", "-encap", "-inkey", t.path("pub.pem"), "-pubin", "-pkeyopt", "hexikme:" + m.hex(),
                  "-out", t.path("ct.bin"), "-secret", t.path("ss.bin"))
            ct, ss = t.read("ct.bin"), t.read("ss.bin")
            C.run("pkeyutl", "-decap", "-inkey", t.path("k.pem"), "-in", t.path("ct.bin"), "-secret", t.path("ss2.bin"))
            assert t.read("ss2.bin") == ss
            idx = (101 * i + 7) % len(ct)
            bad = bytearray(ct)
            bad[idx] ^= 1 << (i % 8)
            t.write("bad.bin", bytes(bad))
            C.run("pkeyutl", "-decap", "-inkey", t.path("k.pem"), "-in", t.path("bad.bin"), "-secret", t.path("ss3.bin"))
            rej = t.read("ss3.bin")
            assert rej != ss
            out += "\t".join([name, seed.hex(), ek.hex(), dk.hex(), m.hex(), ct.hex(), ss.hex(), rej.hex(), str(idx), str(i % 8)]) + "\n"
            print(name, i, len(ek), len(dk), len(ct), file=sys.stderr)
    C.write_tsv("ossl_mlkem.tsv", out)


def dsa_sign(t, msg, opts):
    t.write("m.bin", msg)
    args = ["pkeyutl", "-sign", "-inkey", t.path("k.pem"), "-rawin", "-in", t.path("m.bin"), "-out", t.path("s.bin")]
    for o in opts:
        args += ["-pkeyopt", o]
    C.run(*args)
    return t.read("s.bin")


def dsa_verify(t, msg, sig, opts):
    t.write("m.bin", msg)
    t.write("s.bin", sig)
    args = ["pkeyutl", "-verify", "-pubin", "-inkey", t.path("pub.pem"), "-rawin", "-in", t.path("m.bin"), "-sigfile", t.path("s.bin")]
    for o in opts:
        args += ["-pkeyopt", o]
    return C.run(*args, check=False).returncode == 0


def gen_dsa():
    t = C.Tmp()
    out = C.header("ML-DSA cross-check (tests/data/ossl_pq_oracle.py)",
                   "set, seed xi, pk, sk, kind(det|hedged|internal|mu), message (M' | mu), context, rnd|-, signature")
    for si, (name, sklen, pklen) in enumerate(DSA):
        for i in range(2):
            seed = pattern(5 + si, i, 32)
            pk, priv = load_key(t, name, seed)
            sk = priv[-sklen:]
            assert len(pk) == pklen
            tr = hashlib.shake_256(pk).digest(64)
            msg = pattern(3 + si, i, 5 + 40 * i)
            ctx = pattern(7, i, 3 * i)
            rnd = pattern(11 + si, i, 32)
            ctxo = ["hexcontext-string:" + ctx.hex()] if ctx else []
            s_det = dsa_sign(t, msg, ["deterministic:1"] + ctxo)
            s_hed = dsa_sign(t, msg, ["hextest-entropy:" + rnd.hex()] + ctxo)
            mp = b"\x00" + bytes([len(ctx)]) + ctx + msg
            s_int = dsa_sign(t, mp, ["message-encoding:0", "deterministic:1"])
            assert s_int == s_det, "M' = 0 || |ctx| || ctx || M"
            mu = hashlib.shake_256(tr + mp).digest(64)
            t.write("mu.bin", mu)
            args = ["pkeyutl", "-sign", "-inkey", t.path("k.pem"), "-rawin", "-in", t.path("mu.bin"), "-pkeyopt", "mu:1",
                    "-pkeyopt", "deterministic:1", "-out", t.path("s.bin")]
            C.run(*args)
            s_mu = t.read("s.bin")
            assert s_mu == s_det, "mu = SHAKE256(tr || M')"
            # a second internal row with an M' that is not of the pure shape, hedged
            mp2 = b"free-form M prime " + pattern(2, i, 20)
            s_int2 = dsa_sign(t, mp2, ["message-encoding:0", "hextest-entropy:" + rnd.hex()])
            for kind, m_, c_, r_, sg in [("det", msg, ctx, None, s_det), ("hedged", msg, ctx, rnd, s_hed),
                                         ("internal", mp2, b"", rnd, s_int2), ("mu", mu, b"", None, s_mu)]:
                out += "\t".join([name, seed.hex(), pk.hex(), sk.hex(), kind, m_.hex(), c_.hex(), r_.hex() if r_ else "-", sg.hex()]) + "\n"
            print(name, i, len(pk), len(sk), len(s_det), file=sys.stderr)
    C.write_tsv("ossl_mldsa.tsv", out)


def back(d):
    t = C.Tmp()
    ok = bad = 0
    # ML-KEM: rows of DIR/mlkem.tsv: set, seed, ek, ct, ss
    for line in open(os.path.join(d, "mlkem.tsv")):
        if line.startswith("#") or not line.strip():
            continue
        name, seed, ek, ct, ss = line.rstrip("\n").split("\t")
        pk, _ = load_key(t, name, bytes.fromhex(seed))
        assert pk.hex() == ek, "cryptokit's encapsulation key differs from OpenSSL's for the same seed"
        t.write("ct.bin", bytes.fromhex(ct))
        C.run("pkeyutl", "-decap", "-inkey", t.path("k.pem"), "-in", t.path("ct.bin"), "-secret", t.path("ss.bin"))
        good = t.read("ss.bin").hex() == ss
        print(name, "OpenSSL decapsulates cryptokit's ciphertext:", good)
        ok += good
        bad += not good
    # ML-DSA: rows of DIR/mldsa.tsv: set, seed, pk, kind, msg, ctx, rnd, sig
    for line in open(os.path.join(d, "mldsa.tsv")):
        if line.startswith("#") or not line.strip():
            continue
        name, seed, pk, kind, msg, ctx, rnd, sig = line.rstrip("\n").split("\t")
        pk2, _ = load_key(t, name, bytes.fromhex(seed))
        assert pk2.hex() == pk
        opts = ["hexcontext-string:" + ctx] if (ctx and kind in ("det", "hedged")) else []
        if kind == "internal":
            opts = ["message-encoding:0"]
        if kind == "mu":
            opts = ["mu:1"]
        good = dsa_verify(t, bytes.fromhex(msg), bytes.fromhex(sig), opts)
        bs = bytearray(bytes.fromhex(sig))
        bs[10] ^= 1
        assert not dsa_verify(t, bytes.fromhex(msg), bytes(bs), opts)
        print(name, kind, "OpenSSL verifies cryptokit:", good)
        ok += good
        bad += not good
    print("agree %d, disagree %d" % (ok, bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "back":
        back(sys.argv[2])
    else:
        gen_kem()
        gen_dsa()
