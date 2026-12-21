"""OpenSSL cross-check data for DSA and finite-field Diffie-Hellman. ORACLE data, see ossl_common.py.

Uses the `openssl` command line to make domain parameters (`genpkey -genparam`, including the named groups of OpenSSL's table)
and the Python `cryptography` package (which links the same OpenSSL) to build keys from numbers chosen here, sign, verify and
derive.

    OPENSSL=openssl python ossl_ff_oracle.py              # writes ossl_dsa.tsv and ossl_dh.tsv
    OPENSSL=openssl python ossl_ff_oracle.py back DIR     # OpenSSL checks what cryptokit produced

ossl_dsa.tsv rows: L N p q g | key x y | sig hash digest DER (one row per signature)
ossl_dh.tsv rows: group p g q|- xa ya xb yb z   (y = g^x mod p and z = y_b^xa mod p, both computed by OpenSSL)
"""

import hashlib
import os
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, utils

import ossl_common as C

HASH = {"sha1": hashes.SHA1, "sha224": hashes.SHA224, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
DSA_SIZES = [(1024, 160), (2048, 224), (2048, 256), (3072, 256)]
# OpenSSL group name -> (cryptokit name, bit width of the private exponent used here)
DH_GROUPS = [
    ("modp_1536", 200), ("modp_2048", 256), ("modp_3072", 256), ("modp_4096", 256), ("modp_6144", 256), ("modp_8192", 256),
    ("dh_1024_160", 150), ("dh_2048_224", 200), ("dh_2048_256", 250),
    ("ffdhe2048", 232), ("ffdhe3072", 280), ("ffdhe4096", 328), ("ffdhe6144", 376), ("ffdhe8192", 400),
]


def be(i, n=None):
    n = n or max(1, (i.bit_length() + 7) // 8)
    return i.to_bytes(n, "big").hex()


def scalar(tag, bits, bound=None):
    h = b""
    k = 0
    while len(h) < bits // 8 + 8:
        h += hashlib.sha512(("%s/%d" % (tag, k)).encode()).digest()
        k += 1
    v = int.from_bytes(h, "big") % (1 << bits)
    v |= 1 << (bits - 1)  # top bit set: exactly `bits` bits
    if bound is not None:
        v = v % (bound - 2) + 1
    return v


def dsa_params(t):
    """The (p, q, g) of the DSA parameter file p.pem, read from `openssl pkeyparam -text`."""
    import re
    txt = C.run("pkeyparam", "-in", t.path("p.pem"), "-text", "-noout").stdout.decode().replace("\r", "")
    v = {}
    for m in re.finditer(r"^([PQG]):\s*\n((?:\s+[0-9a-f:]+\n)+)", txt, re.M):
        v[m.group(1)] = int(re.sub(r"[^0-9a-f]", "", m.group(2)), 16)
    return dsa.DSAParameterNumbers(v["P"], v["Q"], v["G"])


def gen_dsa():
    t = C.Tmp()
    out = C.header("DSA cross-check (tests/data/ossl_ff_oracle.py)", "dsaparams L N p q g | key x y | sig hash digest DER")
    for L, N in DSA_SIZES:
        C.run("genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", "dsa_paramgen_bits:%d" % L,
              "-pkeyopt", "dsa_paramgen_q_bits:%d" % N, "-out", t.path("p.pem"))
        pn = dsa_params(t)
        assert pn.p.bit_length() == L and pn.q.bit_length() == N
        out += "\t".join(["dsaparams", str(L), str(N), be(pn.p), be(pn.q), be(pn.g)]) + "\n"
        for ki in range(2):
            x = scalar("dsa%d/%d/%d" % (L, N, ki), N - 1, pn.q)
            y = pow(pn.g, x, pn.p)
            key = dsa.DSAPrivateNumbers(x, dsa.DSAPublicNumbers(y, pn)).private_key()
            assert key.public_key().public_numbers().y == y
            out += "\t".join(["key", str(L), str(N), be(x, (N + 7) // 8), be(y, (L + 7) // 8)]) + "\n"
            for h in ("sha1", "sha224", "sha256", "sha384", "sha512"):
                for mi in range(2):
                    msg = ("dsa %d/%d key %d message %d" % (L, N, ki, mi)).encode() * (1 + 5 * mi)
                    dig = hashlib.new(h, msg).digest()
                    sig = key.sign(dig, utils.Prehashed(HASH[h]()))
                    out += "\t".join(["sig", str(L), str(N), str(ki), h, dig.hex(), sig.hex()]) + "\n"
        print("DSA", L, N, file=sys.stderr)
    C.write_tsv("ossl_dsa.tsv", out)


def gen_dh():
    t = C.Tmp()
    out = C.header("DH cross-check (tests/data/ossl_ff_oracle.py)", "group p g q|- xa ya xb yb z")
    for name, xbits in DH_GROUPS:
        C.run("genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:" + name, "-out", t.path("p.pem"))
        pn = serialization.load_pem_parameters(t.read("p.pem")).parameter_numbers()
        plen = (pn.p.bit_length() + 7) // 8
        xa = scalar(name + "/a", xbits)
        xb = scalar(name + "/b", xbits)
        pars = dh.DHParameterNumbers(pn.p, pn.g, pn.q)
        ka = dh.DHPrivateNumbers(xa, dh.DHPublicNumbers(pow(pn.g, xa, pn.p), pars)).private_key()
        kb = dh.DHPrivateNumbers(xb, dh.DHPublicNumbers(pow(pn.g, xb, pn.p), pars)).private_key()
        ya = ka.public_key().public_numbers().y
        yb = kb.public_key().public_numbers().y
        z = ka.exchange(kb.public_key())
        assert z == kb.exchange(ka.public_key())
        out += "\t".join([name, be(pn.p), be(pn.g), be(pn.q) if pn.q else "-", be(xa), be(ya, plen), be(xb), be(yb, plen), z.hex()]) + "\n"
        print("DH", name, plen, len(z), file=sys.stderr)
    C.write_tsv("ossl_dh.tsv", out)


def back():
    d = sys.argv[2]
    ok = bad = 0
    # DSA: DIR/dsa.tsv: p q g y hash digest DER
    for line in open(os.path.join(d, "dsa.tsv")):
        if line.startswith("#") or not line.strip():
            continue
        p, q, g, y, h, dig, sig = line.rstrip("\n").split("\t")
        pn = dsa.DSAParameterNumbers(int(p, 16), int(q, 16), int(g, 16))
        pub = dsa.DSAPublicNumbers(int(y, 16), pn).public_key()
        try:
            pub.verify(bytes.fromhex(sig), bytes.fromhex(dig), utils.Prehashed(HASH[h]()))
            good = True
        except Exception:
            good = False
        bs = bytearray(bytes.fromhex(sig))
        bs[-1] ^= 1
        try:
            pub.verify(bytes(bs), bytes.fromhex(dig), utils.Prehashed(HASH[h]()))
            raise SystemExit("oracle accepts a corrupt signature")
        except SystemExit:
            raise
        except Exception:
            pass
        ok += good
        bad += not good
    # DH: DIR/dh.tsv: p g q|- ya yb za zb  (cryptokit's two public values and the secret from each side, x's too)
    for line in open(os.path.join(d, "dh.tsv")):
        if line.startswith("#") or not line.strip():
            continue
        p, g, q, xa, ya, xb, yb, z = line.rstrip("\n").split("\t")
        pars = dh.DHParameterNumbers(int(p, 16), int(g, 16), int(q, 16) if q != "-" else None)
        ka = dh.DHPrivateNumbers(int(xa, 16), dh.DHPublicNumbers(pow(int(g, 16), int(xa, 16), int(p, 16)), pars)).private_key()
        kb = dh.DHPrivateNumbers(int(xb, 16), dh.DHPublicNumbers(pow(int(g, 16), int(xb, 16), int(p, 16)), pars)).private_key()
        good = (ka.public_key().public_numbers().y == int(ya, 16) and kb.public_key().public_numbers().y == int(yb, 16)
                and ka.exchange(kb.public_key()).hex() == z and kb.exchange(ka.public_key()).hex() == z)
        ok += good
        bad += not good
    print("agree %d, disagree %d" % (ok, bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "back":
        back()
    else:
        gen_dsa()
        gen_dh()
