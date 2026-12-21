"""OpenSSL cross-check data for the short-Weierstrass and binary-field curves. ORACLE data, see ossl_common.py.

    OPENSSL=openssl python ossl_ec_oracle.py              # writes ossl_ec.tsv
    OPENSSL=openssl python ossl_ec_oracle.py back DIR     # OpenSSL checks what cryptokit produced
                                                           # (`CRYPTOKIT_XCHECK_DIR=DIR cargo test --all-features
                                                           #  --test crosscheck_emit -- --ignored`)

Curves: P-192, P-224, P-256, P-384, P-521, secp256k1, brainpoolP224r1 to P512r1, and the eight NIST binary curves K/B-233, 283,
409, 571 (OpenSSL: sect233k1 ... sect571r1). Private scalars are chosen here (a hash of the curve name and an index, reduced
into [1, n-1] with the order `n` OpenSSL prints) and handed to OpenSSL as a SEC1 ECPrivateKey without the public key, so OpenSSL
computes `d G` itself. Rows (tab separated):

    key   curve  d  uncompressed-point  compressed-point(`-conv_form compressed`)
    ecdsa curve  hash  digest  pub  DER-signature (OpenSSL `dgst -<hash> -sign` of the message whose digest this is)
    ecdh  curve  d_a  pub_a  d_b  pub_b  shared-secret (OpenSSL `pkeyutl -derive`: the x coordinate)
"""

import hashlib
import os
import re
import sys

import ossl_common as C

# (cryptokit module, OpenSSL curve name)
CURVES = [
    ("p192", "prime192v1"), ("p224", "secp224r1"), ("p256", "prime256v1"), ("p384", "secp384r1"), ("p521", "secp521r1"),
    ("secp256k1", "secp256k1"),
    ("bp224r1", "brainpoolP224r1"), ("bp256r1", "brainpoolP256r1"), ("bp320r1", "brainpoolP320r1"),
    ("bp384r1", "brainpoolP384r1"), ("bp512r1", "brainpoolP512r1"),
    ("sectk233", "sect233k1"), ("sectb233", "sect233r1"), ("sectk283", "sect283k1"), ("sectb283", "sect283r1"),
    ("sectk409", "sect409k1"), ("sectb409", "sect409r1"), ("sectk571", "sect571k1"), ("sectb571", "sect571r1"),
]
HASHES = ["sha1", "sha224", "sha256", "sha384", "sha512"]
NKEYS = 8


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def order_of(t, curve):
    txt = C.run("ecparam", "-name", curve, "-param_enc", "explicit", "-text", "-noout").stdout.decode()
    m = re.search(r"Order:\s*((?:[0-9a-f]{2}:?\s*)+)", txt)
    return int(re.sub(r"[^0-9a-f]", "", m.group(1)), 16)


def curve_oid_tlv(curve):
    return C.run("ecparam", "-name", curve, "-outform", "DER").stdout


def make_key(t, curve, oid, d, nlen, name):
    dd = d.to_bytes(nlen, "big")
    der = tlv(0x30, tlv(0x02, b"\x01") + tlv(0x04, dd) + tlv(0xA0, oid))
    t.write(name + ".der", der)
    C.run("pkey", "-inform", "DER", "-in", t.path(name + ".der"), "-out", t.path(name + ".pem"))
    C.run("pkey", "-in", t.path(name + ".pem"), "-pubout", "-out", t.path(name + "_pub.pem"))
    C.run("pkey", "-in", t.path(name + ".pem"), "-pubout", "-outform", "DER", "-out", t.path("p.der"))
    unc = C.spki_raw(t.read("p.der"))
    C.run("pkey", "-in", t.path(name + ".pem"), "-pubout", "-ec_conv_form", "compressed", "-outform", "DER", "-out", t.path("p.der"))
    comp = C.spki_raw(t.read("p.der"))
    return unc, comp


def scalar(curve, i, n):
    h = b""
    k = 0
    while len(h) < (n.bit_length() + 7) // 8 + 16:
        h += hashlib.sha512(("%s/%d/%d" % (curve, i, k)).encode()).digest()
        k += 1
    return int.from_bytes(h, "big") % (n - 1) + 1


def gen():
    t = C.Tmp()
    out = C.header("EC cross-check (tests/data/ossl_ec_oracle.py)", "key|ecdsa|ecdh rows, see the script's docstring")
    for mod, curve in CURVES:
        n = order_of(t, curve)
        nlen = (n.bit_length() + 7) // 8
        oid = curve_oid_tlv(curve)
        keys = []
        for i in range(NKEYS):
            d = scalar(curve, i, n)
            unc, comp = make_key(t, curve, oid, d, nlen, "k%d" % i)
            keys.append((d, unc, comp))
            out += "\t".join(["key", mod, d.to_bytes(nlen, "big").hex(), unc.hex(), comp.hex()]) + "\n"
        assert {c[0] for _, _, c in keys} == {2, 3}, "both compressed-point octets must occur on " + curve
        # ECDSA: OpenSSL signs, two messages x five hashes, keys 0 and 1
        for ki in (0, 1):
            for mi in range(2):
                msg = ("ossl cross-check %s key %d message %d" % (curve, ki, mi)).encode() * (1 + 3 * mi)
                t.write("msg.bin", msg)
                for h in HASHES:
                    C.run("dgst", "-" + h, "-sign", t.path("k%d.pem" % ki), "-out", t.path("sig.der"), t.path("msg.bin"))
                    sig = t.read("sig.der")
                    dig = hashlib.new(h, msg).digest()
                    out += "\t".join(["ecdsa", mod, h, dig.hex(), keys[ki][1].hex(), sig.hex()]) + "\n"
        # ECDH: pairs (0,1), (2,3), (4,5)
        for a, b in ((0, 1), (2, 3), (4, 5)):
            C.run("pkeyutl", "-derive", "-inkey", t.path("k%d.pem" % a), "-peerkey", t.path("k%d_pub.pem" % b), "-out", t.path("z.bin"))
            z1 = t.read("z.bin")
            C.run("pkeyutl", "-derive", "-inkey", t.path("k%d.pem" % b), "-peerkey", t.path("k%d_pub.pem" % a), "-out", t.path("z.bin"))
            assert z1 == t.read("z.bin")
            out += "\t".join(["ecdh", mod, keys[a][0].to_bytes(nlen, "big").hex(), keys[a][1].hex(),
                              keys[b][0].to_bytes(nlen, "big").hex(), keys[b][1].hex(), z1.hex()]) + "\n"
        print(curve, nlen, file=sys.stderr)
    C.write_tsv("ossl_ec.tsv", out)


def back(d):
    """DIR/ec.tsv: curve-module, d, pub (cryptokit's uncompressed), pub-compressed, hash, digest-source-msg, DER sig, peer d, ecdh secret."""
    t = C.Tmp()
    names = dict(CURVES)
    ok = bad = 0
    for line in open(os.path.join(d, "ec.tsv")):
        if line.startswith("#") or not line.strip():
            continue
        kind, mod, *f = line.rstrip("\n").split("\t")
        curve = names[mod]
        n = order_of(t, curve)
        nlen = (n.bit_length() + 7) // 8
        oid = curve_oid_tlv(curve)
        if kind == "ecdsa":
            dd, pub, comp, h, msg, sig = f
            unc, cmp_ = make_key(t, curve, oid, int(dd, 16), nlen, "a")
            good = unc.hex() == pub and cmp_.hex() == comp
            t.write("msg.bin", bytes.fromhex(msg))
            t.write("sig.der", bytes.fromhex(sig))
            r = C.run("dgst", "-" + h, "-verify", t.path("a_pub.pem"), "-signature", t.path("sig.der"), t.path("msg.bin"), check=False)
            good = good and r.returncode == 0
            bs = bytearray(bytes.fromhex(sig))
            bs[-1] ^= 1
            t.write("sig.der", bytes(bs))
            r = C.run("dgst", "-" + h, "-verify", t.path("a_pub.pem"), "-signature", t.path("sig.der"), t.path("msg.bin"), check=False)
            assert r.returncode != 0, "oracle accepts a corrupt signature"
        else:
            da, db, z = f
            ua, _ = make_key(t, curve, oid, int(da, 16), nlen, "a")
            ub, _ = make_key(t, curve, oid, int(db, 16), nlen, "b")
            C.run("pkeyutl", "-derive", "-inkey", t.path("a.pem"), "-peerkey", t.path("b_pub.pem"), "-out", t.path("z.bin"))
            good = t.read("z.bin").hex() == z
        ok += good
        bad += not good
        if not good:
            print("DISAGREE", kind, mod)
    print("agree %d, disagree %d" % (ok, bad))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "back":
        back(sys.argv[2])
    else:
        gen()
