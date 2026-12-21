"""OpenSSL cross-check data for Ed25519 (pure, ctx, ph), Ed448 (pure with context, ph), X25519 and X448. ORACLE data, see
ossl_common.py.

    OPENSSL=openssl python ossl_ed_oracle.py              # writes ossl_ed.tsv and ossl_x.tsv
    OPENSSL=openssl python ossl_ed_oracle.py back DIR     # OpenSSL checks what cryptokit produced

Keys are handed to OpenSSL as PKCS #8 with the seed (or the X25519/X448 scalar) chosen here, so OpenSSL derives the public key.
Signing is `pkeyutl -sign -rawin -pkeyopt instance:<Ed25519|Ed25519ctx|Ed25519ph|Ed448|Ed448ph> -pkeyopt hexcontext-string:`.

ossl_ed.tsv: alg(ed25519|ed448) kind(pure|ctx|ph) seed pub context message signature
ossl_x.tsv:  alg(x25519|x448) d_a pub_a d_b pub_b shared-secret   (pub = OpenSSL's `d G`; both directions agree)
"""

import hashlib
import os
import sys

import ossl_common as C

# PKCS #8 headers: SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { OCTET STRING key } }
HDR = {
    "ed25519": bytes.fromhex("302e020100300506032b657004220420"),
    "ed448": bytes.fromhex("3047020100300506032b6571043b0439"),
    "x25519": bytes.fromhex("302e020100300506032b656e04220420"),
    "x448": bytes.fromhex("3046020100300506032b656f043a0438"),
}
SIZE = {"ed25519": 32, "ed448": 57, "x25519": 32, "x448": 56}
INSTANCE = {("ed25519", "pure"): "Ed25519", ("ed25519", "ctx"): "Ed25519ctx", ("ed25519", "ph"): "Ed25519ph",
            ("ed448", "pure"): "Ed448", ("ed448", "ph"): "Ed448ph"}


def pat(tag, n):
    out = b""
    k = 0
    while len(out) < n:
        out += hashlib.sha256(("%s/%d" % (tag, k)).encode()).digest()
        k += 1
    return out[:n]


def load(t, alg, secret, name="k"):
    t.write(name + ".der", HDR[alg] + secret)
    C.run("pkey", "-inform", "DER", "-in", t.path(name + ".der"), "-out", t.path(name + ".pem"))
    C.run("pkey", "-in", t.path(name + ".pem"), "-pubout", "-out", t.path(name + "_pub.pem"))
    C.run("pkey", "-in", t.path(name + ".pem"), "-pubout", "-outform", "DER", "-out", t.path("p.der"))
    return C.spki_raw(t.read("p.der"))


def opts_for(alg, kind, ctx):
    o = ["instance:" + INSTANCE[(alg, kind)]]
    if ctx:
        o.append("hexcontext-string:" + ctx.hex())
    return o


def sign(t, name, msg, opts):
    t.write("m.bin", msg)
    args = ["pkeyutl", "-sign", "-inkey", t.path(name + ".pem"), "-rawin", "-in", t.path("m.bin"), "-out", t.path("s.bin")]
    for o in opts:
        args += ["-pkeyopt", o]
    C.run(*args)
    return t.read("s.bin")


def verify(t, name, msg, sig, opts):
    t.write("m.bin", msg)
    t.write("s.bin", sig)
    args = ["pkeyutl", "-verify", "-pubin", "-inkey", t.path(name + "_pub.pem"), "-rawin", "-in", t.path("m.bin"), "-sigfile", t.path("s.bin")]
    for o in opts:
        args += ["-pkeyopt", o]
    return C.run(*args, check=False).returncode == 0


def gen():
    t = C.Tmp()
    out = C.header("EdDSA cross-check (tests/data/ossl_ed_oracle.py)", "alg kind seed pub context message signature")
    for alg in ("ed25519", "ed448"):
        kinds = ["pure", "ph"] + (["ctx"] if alg == "ed25519" else [])
        for ki in range(3):
            seed = pat("%s/seed/%d" % (alg, ki), SIZE[alg])
            pub = load(t, alg, seed)
            for kind in kinds:
                for ctxlen, msglen in ((0, 1), (3, 2), (255, 64), (7, 1000)):  # the command line refuses an empty message
                    if kind == "ctx" and ctxlen == 0:
                        continue  # RFC 8032 5.1: the context of Ed25519ctx should not be empty
                    if kind == "pure" and alg == "ed25519" and ctxlen:
                        continue  # pure Ed25519 has no context
                    ctx = pat("ctx/%d" % ctxlen, ctxlen)
                    msg = pat("msg/%d/%d" % (ki, msglen), msglen)
                    sig = sign(t, "k", msg, opts_for(alg, kind, ctx))
                    out += "\t".join([alg, kind, seed.hex(), pub.hex(), ctx.hex(), msg.hex(), sig.hex()]) + "\n"
        print(alg, file=sys.stderr)
    C.write_tsv("ossl_ed.tsv", out)
    out = C.header("X25519/X448 cross-check (tests/data/ossl_ed_oracle.py)", "alg d_a pub_a d_b pub_b shared")
    for alg in ("x25519", "x448"):
        for i in range(6):
            da = pat("%s/a/%d" % (alg, i), SIZE[alg])
            db = pat("%s/b/%d" % (alg, i), SIZE[alg])
            if i == 5:  # already-clamped and all-ones scalars
                da = b"\xff" * SIZE[alg]
            pa = load(t, alg, da, "a")
            pb = load(t, alg, db, "b")
            C.run("pkeyutl", "-derive", "-inkey", t.path("a.pem"), "-peerkey", t.path("b_pub.pem"), "-out", t.path("z.bin"))
            z = t.read("z.bin")
            C.run("pkeyutl", "-derive", "-inkey", t.path("b.pem"), "-peerkey", t.path("a_pub.pem"), "-out", t.path("z2.bin"))
            assert z == t.read("z2.bin")
            out += "\t".join([alg, da.hex(), pa.hex(), db.hex(), pb.hex(), z.hex()]) + "\n"
    C.write_tsv("ossl_x.tsv", out)


def back(d):
    t = C.Tmp()
    ok = bad = 0
    for line in open(os.path.join(d, "ed.tsv")):
        if line.startswith("#") or not line.strip():
            continue
        alg, kind, seed, pub, ctx, msg, sig = line.rstrip("\n").split("\t")
        pk = load(t, alg, bytes.fromhex(seed))
        opts = opts_for(alg, kind, bytes.fromhex(ctx))
        good = pk.hex() == pub and verify(t, "k", bytes.fromhex(msg), bytes.fromhex(sig), opts)
        bs = bytearray(bytes.fromhex(sig))
        bs[0] ^= 1
        assert not verify(t, "k", bytes.fromhex(msg), bytes(bs), opts)
        ok += good
        bad += not good
        if not good:
            print("DISAGREE", alg, kind)
    for line in open(os.path.join(d, "x.tsv")):
        if line.startswith("#") or not line.strip():
            continue
        alg, da, pa, db, pb, z = line.rstrip("\n").split("\t")
        ua = load(t, alg, bytes.fromhex(da), "a")
        ub = load(t, alg, bytes.fromhex(db), "b")
        C.run("pkeyutl", "-derive", "-inkey", t.path("a.pem"), "-peerkey", t.path("b_pub.pem"), "-out", t.path("z.bin"))
        good = ua.hex() == pa and ub.hex() == pb and t.read("z.bin").hex() == z
        ok += good
        bad += not good
        if not good:
            print("DISAGREE", alg)
    print("agree %d, disagree %d" % (ok, bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "back":
        back(sys.argv[2])
    else:
        gen()
