"""OpenSSL cross-check data for COFACTOR ECDH on the NIST binary curves. ORACLE data, see ossl_common.py.

    OPENSSL=openssl python ossl_ecdh_cofactor_oracle.py     # writes ossl_ecdh_cofactor.tsv

The standard that fixes the primitive is SP 800-56A rev. 3 section 5.7.1.2 (ECC CDH: P = h d Q, output the x coordinate), which
is SEC 1 section 3.3.2 as RFC 5656 section 4 names it. OpenSSL computes it with `pkeyutl -derive -pkeyopt ecdh_cofactor_mode:1`;
the plain primitive (SEC 1 section 3.3.1, `d Q`) with `ecdh_cofactor_mode:0`. Private scalars are those of ossl_ec_oracle.py
(the same hash of curve name and index), so the keys here are the keys of `ossl_ec.tsv`. Rows (tab separated):

    cofactor  curve  h  d_a  pub_a  d_b  pub_b  z_cofactor  z_plain  d_a_h  z_plain_of_d_a_h
        d_a_h = h * d_a mod n; z_plain_of_d_a_h is OpenSSL's plain ECDH with the private scalar d_a_h and the peer pub_b, so
        the file itself states the identity z_cofactor == plain ECDH with the scalar h d mod n (both are the x coordinate of
        h d Q), computed by OpenSSL twice, along two code paths.

Only the eight binary curves have h > 1 among the curves of this crate.
"""

import sys

import ossl_common as C
import ossl_ec_oracle as E

BIN = [("sectk233", "sect233k1", 4), ("sectb233", "sect233r1", 2), ("sectk283", "sect283k1", 4), ("sectb283", "sect283r1", 2),
       ("sectk409", "sect409k1", 4), ("sectb409", "sect409r1", 2), ("sectk571", "sect571k1", 4), ("sectb571", "sect571r1", 2)]


def derive(t, a, b, mode):
    C.run("pkeyutl", "-derive", "-inkey", t.path(a + ".pem"), "-peerkey", t.path(b + "_pub.pem"),
          "-pkeyopt", "ecdh_cofactor_mode:%d" % mode, "-out", t.path("z.bin"))
    return t.read("z.bin")


def main():
    t = C.Tmp()
    out = C.header("EC cofactor ECDH (tests/data/ossl_ecdh_cofactor_oracle.py)",
                   "cofactor rows, see the script's docstring")
    for mod, curve, h in BIN:
        n = E.order_of(t, curve)
        nlen = (n.bit_length() + 7) // 8
        oid = E.curve_oid_tlv(curve)
        keys = []
        for i in range(6):
            d = E.scalar(curve, i, n)
            unc, _ = E.make_key(t, curve, oid, d, nlen, "k%d" % i)
            keys.append((d, unc))
        for a, b in ((0, 1), (2, 3), (4, 5)):
            za = derive(t, "k%d" % a, "k%d" % b, 1)
            zb = derive(t, "k%d" % b, "k%d" % a, 1)
            assert za == zb, "cofactor ECDH is symmetric"
            zp = derive(t, "k%d" % a, "k%d" % b, 0)
            assert za != zp, "h > 1 must change the secret"
            dh = h * keys[a][0] % n
            E.make_key(t, curve, oid, dh, nlen, "kh")
            zh = derive(t, "kh", "k%d" % b, 0)
            assert zh == za, "cofactor ECDH is the plain ECDH of h d mod n"
            out += "\t".join(["cofactor", mod, str(h), keys[a][0].to_bytes(nlen, "big").hex(), keys[a][1].hex(),
                              keys[b][0].to_bytes(nlen, "big").hex(), keys[b][1].hex(), za.hex(), zp.hex(),
                              dh.to_bytes(nlen, "big").hex(), zh.hex()]) + "\n"
        print(curve, h, file=sys.stderr)
    C.write_tsv("ossl_ecdh_cofactor.tsv", out)


if __name__ == "__main__":
    main()
