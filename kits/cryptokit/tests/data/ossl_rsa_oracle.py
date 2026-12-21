"""OpenSSL cross-check data for RSA: PSS with every salt length and a different MGF1 hash, OAEP with every hash and MGF1 hash
pair and a label, PKCS #1 v1.5 signatures and encryption, on keys OpenSSL generated. ORACLE data, see ossl_common.py. Uses the
Python `cryptography` package (which links the same OpenSSL).

    OPENSSL=openssl python ossl_rsa_oracle.py              # writes ossl_rsa.tsv
    OPENSSL=openssl python ossl_rsa_oracle.py back DIR     # OpenSSL checks what cryptokit produced
                                                            # (`CRYPTOKIT_XCHECK_DIR=DIR cargo test --all-features
                                                            #  --test crosscheck_emit -- --ignored`)

Rows: key name n e d p q dp dq qinv | pss key hash mgf salt msg sig | oaep key hash mgf label msg ct | pkcs1 key hash msg sig
| pkcs1enc key msg ct. (`tests/data/rsa_ext_oracle.py` has the earlier table, with MGF1 hash equal to the hash.)
"""

import hashlib
import os
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import ossl_common as C

H = {
    "sha1": hashes.SHA1, "sha224": hashes.SHA224, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512,
    "sha512_224": hashes.SHA512_224, "sha512_256": hashes.SHA512_256, "sha3_224": hashes.SHA3_224, "sha3_256": hashes.SHA3_256,
    "sha3_384": hashes.SHA3_384, "sha3_512": hashes.SHA3_512,
}
OAEP_H = ["sha1", "sha224", "sha256", "sha384", "sha512"]
KEYS = [("r3072", 3072, 65537), ("r2048e17", 2048, 17)]
x = lambda i: format(i, "x")


def pat(tag, n):
    out = b""
    k = 0
    while len(out) < n:
        out += hashlib.sha256(("%s/%d" % (tag, k)).encode()).digest()
        k += 1
    return out[:n]


def pss_cases(bits):
    em = (bits - 1 + 7) // 8
    out = []
    for h in H:
        out.append((h, h))
    for h in ("sha1", "sha256", "sha512", "sha3_256"):
        for m in ("sha1", "sha256", "sha384", "sha512", "sha3_256"):
            if m != h:
                out.append((h, m))
    return out


def salts(h, bits):
    hl = H[h]().digest_size
    em = (bits - 1 + 7) // 8
    return [0, hl, em - hl - 2]


def gen():
    out = C.header("RSA cross-check (tests/data/ossl_rsa_oracle.py)", "key | pss | oaep | pkcs1 | pkcs1enc rows, see the docstring")
    keys = {}
    for name, bits, e in KEYS:
        if e in (3, 65537):
            k = rsa.generate_private_key(e, bits)  # the package refuses other exponents; the command line does not
        else:
            t = C.Tmp()
            C.run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:%d" % bits, "-pkeyopt", "rsa_keygen_pubexp:%d" % e,
                  "-out", t.path("k.pem"))
            k = serialization.load_pem_private_key(t.read("k.pem"), None)
            assert k.private_numbers().public_numbers.e == e
        pn = k.private_numbers()
        keys[name] = k
        out += "\t".join(["key", name, x(pn.public_numbers.n), x(e), x(pn.d), x(pn.p), x(pn.q), x(pn.dmp1), x(pn.dmq1), x(pn.iqmp)]) + "\n"
    for name, bits, e in KEYS:
        k = keys[name]
        for h, m in pss_cases(bits):
            for s in salts(h, bits):
                msg = pat("pss/%s/%s/%d" % (h, m, s), 33)
                sig = k.sign(msg, padding.PSS(padding.MGF1(H[m]()), s), H[h]())
                out += "\t".join(["pss", name, h, m, str(s), msg.hex(), sig.hex()]) + "\n"
        for h in OAEP_H:
            for m in OAEP_H:
                for label in (b"", pat("label", 9)):
                    msg = pat("oaep/%s/%s/%d" % (h, m, len(label)), 1 + len(label) * 3)
                    ct = k.public_key().encrypt(msg, padding.OAEP(padding.MGF1(H[m]()), H[h](), label or None))
                    out += "\t".join(["oaep", name, h, m, label.hex(), msg.hex(), ct.hex()]) + "\n"
        for h in H:
            msg = pat("v15/" + h, 40)
            out += "\t".join(["pkcs1", name, h, msg.hex(), k.sign(msg, padding.PKCS1v15(), H[h]()).hex()]) + "\n"
        for i in range(3):
            msg = pat("v15enc/%d" % i, 5 + 20 * i)
            out += "\t".join(["pkcs1enc", name, msg.hex(), k.public_key().encrypt(msg, padding.PKCS1v15()).hex()]) + "\n"
        print("RSA", name, file=sys.stderr)
    C.write_tsv("ossl_rsa.tsv", out)


def numbers_of(fields):
    n, e, d, p, q, dp, dq, qi = [int(v, 16) for v in fields]
    return rsa.RSAPrivateNumbers(p, q, d, dp, dq, qi, rsa.RSAPublicNumbers(e, n))


def back(dirname):
    """DIR/rsa.tsv: key rows as in ossl_rsa.tsv (the keys), then pss/oaep/pkcs1/pkcs1enc rows from cryptokit; plus DIR/rsa_keys.tsv
    is not used: the keys come from tests/data/ossl_rsa.tsv, which OpenSSL made."""
    keys = {}
    for line in open(os.path.join(C.HERE, "ossl_rsa.tsv")):
        f = line.rstrip("\n").split("\t")
        if f[0] == "key":
            keys[f[1]] = numbers_of(f[2:]).private_key()
    ok = bad = 0
    for line in open(os.path.join(dirname, "rsa.tsv")):
        if line.startswith("#") or not line.strip():
            continue
        f = line.rstrip("\n").split("\t")
        k = keys[f[1]]
        pub = k.public_key()
        try:
            if f[0] == "pss":
                _, _, h, m, s, msg, sig = f
                pub.verify(bytes.fromhex(sig), bytes.fromhex(msg), padding.PSS(padding.MGF1(H[m]()), int(s)), H[h]())
                good = True
            elif f[0] == "oaep":
                _, _, h, m, label, msg, ct = f
                good = k.decrypt(bytes.fromhex(ct), padding.OAEP(padding.MGF1(H[m]()), H[h](), bytes.fromhex(label) or None)) == bytes.fromhex(msg)
            elif f[0] == "pkcs1":
                _, _, h, msg, sig = f
                pub.verify(bytes.fromhex(sig), bytes.fromhex(msg), padding.PKCS1v15(), H[h]())
                good = True
            elif f[0] == "pkcs1enc":
                _, _, msg, ct = f
                good = k.decrypt(bytes.fromhex(ct), padding.PKCS1v15()) == bytes.fromhex(msg)
            else:
                raise SystemExit("row " + f[0])
        except SystemExit:
            raise
        except Exception as ex:
            good = False
            print("DISAGREE", f[:5], ex)
        ok += good
        bad += not good
    print("agree %d, disagree %d" % (ok, bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "back":
        back(sys.argv[2])
    else:
        gen()
