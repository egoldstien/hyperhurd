#!/usr/bin/env python3
"""Generator of tests/data/sm2_oracle.tsv, the SM2 oracle table of round 13.

ORACLE DATA, NOT PUBLISHED VECTORS, and never a source of constants. The SM2 algorithms (GB/T 32918.2 and .4) are not in any served
document. This script holds two things to each other: a textbook big-integer SM2 written here from the published description
(Z_A, e, r, s; C1 || C3 || C2 with the SM3 KDF), and OpenSSL 3.5's SM2 reached through the `openssl` command line. Every row is
checked in both directions before it is written: a signature OpenSSL made verifies here, a signature made here from a chosen nonce is
accepted by OpenSSL, a ciphertext OpenSSL made decrypts here and one made here from a chosen nonce is decrypted by OpenSSL. The
Rust tests then hold cryptokit to the same rows. SM3 is hashlib's (OpenSSL's) here.

    python tests/data/sm2_oracle.py          (deterministic except for OpenSSL's own nonces, which are recorded in the rows)
    OPENSSL=/mingw64/bin/openssl python tests/data/sm2_oracle.py

Columns: kind, id_hex, msg_hex, d_hex, pub_xy_hex, nonce_hex, output_hex
  sig_ossl   output = r||s of a signature OpenSSL produced (nonce column is empty)
  sig_ours   output = r||s from the chosen nonce (OpenSSL verified it)
  enc_ossl   output = C1||C3||C2 that OpenSSL produced
  enc_ours   output = C1||C3||C2 from the chosen nonce (OpenSSL decrypted it)
"""

import hashlib
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OPENSSL = os.environ.get("OPENSSL", "openssl")
P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
A = P - 3
B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
G = (0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7,
     0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0)


def sm3(data):
    return hashlib.new("sm3", data).digest()


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        lam = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) % P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (lam * lam - p[0] - q[0]) % P
    return (x, (lam * (p[0] - x) - p[1]) % P)


def mul(k, p):
    r = None
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def b32(x):
    return x.to_bytes(32, "big")


def za(idb, pub):
    return sm3(len(idb * 8).to_bytes(0, "big") if False else (len(idb) * 8).to_bytes(2, "big") + idb + b32(A) + b32(B) + b32(G[0]) + b32(G[1]) + b32(pub[0]) + b32(pub[1]))


def sign(d, idb, msg, k):
    pub = mul(d, G)
    e = int.from_bytes(sm3(za(idb, pub) + msg), "big")
    x1 = mul(k, G)[0]
    r = (e + x1) % N
    s = pow(1 + d, -1, N) * (k - r * d) % N
    assert r != 0 and r + k != N and s != 0
    return r, s


def verify(pub, idb, msg, r, s):
    e = int.from_bytes(sm3(za(idb, pub) + msg), "big")
    t = (r + s) % N
    pt = add(mul(s, G), mul(t, pub))
    return pt is not None and (e + pt[0]) % N == r


def kdf(z, n):
    out, ct = b"", 1
    while len(out) < n:
        out += sm3(z + ct.to_bytes(4, "big"))
        ct += 1
    return out[:n]


def encrypt(pub, msg, k):
    c1 = mul(k, G)
    x2, y2 = mul(k, pub)
    t = kdf(b32(x2) + b32(y2), len(msg))
    assert any(t) or not msg
    c2 = bytes(a ^ b for a, b in zip(msg, t))
    c3 = sm3(b32(x2) + msg + b32(y2))
    return b"\x04" + b32(c1[0]) + b32(c1[1]) + c3 + c2


def decrypt(d, ct):
    c1 = (int.from_bytes(ct[1:33], "big"), int.from_bytes(ct[33:65], "big"))
    c3, c2 = ct[65:97], ct[97:]
    x2, y2 = mul(d, c1)
    m = bytes(a ^ b for a, b in zip(c2, kdf(b32(x2) + b32(y2), len(c2))))
    assert sm3(b32(x2) + m + b32(y2)) == c3
    return m


def der_len(n):
    return bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255])


def tlv(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def der_int(x):
    b = x.to_bytes((x.bit_length() + 8) // 8, "big")
    return tlv(2, b)


def parse_der_ints(b):
    assert b[0] == 0x30
    i = 2 if b[1] < 128 else 2 + (b[1] & 0x7F)
    out = []
    while i < len(b):
        assert b[i] == 2
        n = b[i + 1]
        out.append(int.from_bytes(b[i + 2 : i + 2 + n], "big"))
        i += 2 + n
    return out


def read_tlvs(der):
    """The children of a DER SEQUENCE as (tag, body), long-form lengths included."""
    assert der[0] == 0x30
    i = 2 if der[1] < 128 else 2 + (der[1] & 0x7F)
    out = []
    while i < len(der):
        tag, n = der[i], der[i + 1]
        i += 2
        if n >= 128:
            k = n & 0x7F
            n = int.from_bytes(der[i : i + k], "big")
            i += k
        out.append((tag, der[i : i + n]))
        i += n
    return out


def ossl(args, **kw):
    return subprocess.run([OPENSSL] + args, check=True, capture_output=True, **kw).stdout


def pem_private(d, pub):
    oid = bytes.fromhex("06082a811ccf5501822d")
    body = der_int(1) + tlv(4, b32(d)) + tlv(0xA0, oid) + tlv(0xA1, tlv(3, b"\0\x04" + b32(pub[0]) + b32(pub[1])))
    der = tlv(0x30, body)
    import base64
    b64 = base64.encodebytes(der).decode()
    return "-----BEGIN EC PRIVATE KEY-----\n" + b64 + "-----END EC PRIVATE KEY-----\n"


def main():
    rows = []
    msgs = [b"", b"a", b"message digest", b"abc" * 20, bytes(range(256))]
    ids = [b"1234567812345678", b"TLSv1.3+GM+Cipher+Suite", b"", b"alice@example.com"]
    tmp = tempfile.mkdtemp()
    seed = 20261219
    for i in range(12):
        seed = (seed * 6364136223846793005 + 1442695040888963407) & (2**64 - 1)
        d = int(hashlib.sha256(b"sm2-d%d" % i).hexdigest(), 16) % (N - 2) + 1
        k = int(hashlib.sha256(b"sm2-k%d" % i).hexdigest(), 16) % (N - 1) + 1
        pub = mul(d, G)
        kp = os.path.join(tmp, "k.pem")
        pp = os.path.join(tmp, "p.pem")
        open(kp, "w").write(pem_private(d, pub))
        ossl(["pkey", "-in", kp, "-pubout", "-out", pp])
        idb, msg = ids[i % len(ids)], msgs[i % len(msgs)]
        mp = os.path.join(tmp, "m")
        open(mp, "wb").write(msg)
        # signatures
        sp = os.path.join(tmp, "s.der")
        ossl(["pkeyutl", "-sign", "-inkey", kp, "-rawin", "-in", mp, "-pkeyopt", "distid:" + idb.decode(), "-out", sp])
        r, s = parse_der_ints(open(sp, "rb").read())
        assert verify(pub, idb, msg, r, s), "OpenSSL signature does not verify here"
        rows.append(("sig_ossl", idb, msg, d, pub, None, b32(r) + b32(s)))
        r, s = sign(d, idb, msg, k)
        open(sp, "wb").write(tlv(0x30, der_int(r) + der_int(s)))
        out = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", pp, "-rawin", "-in", mp, "-sigfile", sp,
                              "-pkeyopt", "distid:" + idb.decode()], capture_output=True)
        assert out.returncode == 0, "OpenSSL rejects the signature made here"
        rows.append(("sig_ours", idb, msg, d, pub, k, b32(r) + b32(s)))
        # encryption (OpenSSL's DER: x, y, C3, C2)
        if msg:
            cp = os.path.join(tmp, "c.der")
            ossl(["pkeyutl", "-encrypt", "-pubin", "-inkey", pp, "-in", mp, "-out", cp])
            der = open(cp, "rb").read()
            assert der[0] == 0x30
            ints, octs = [], []
            for tag, body in read_tlvs(der):
                (ints if tag == 2 else octs).append(int.from_bytes(body, "big") if tag == 2 else body)
            ct = b"\x04" + b32(ints[0]) + b32(ints[1]) + octs[0] + octs[1]
            assert decrypt(d, ct) == msg
            rows.append(("enc_ossl", idb, msg, d, pub, None, ct))
            ct = encrypt(pub, msg, k)
            dp = os.path.join(tmp, "o.der")
            x, y = int.from_bytes(ct[1:33], "big"), int.from_bytes(ct[33:65], "big")
            open(dp, "wb").write(tlv(0x30, der_int(x) + der_int(y) + tlv(4, ct[65:97]) + tlv(4, ct[97:])))
            back = ossl(["pkeyutl", "-decrypt", "-inkey", kp, "-in", dp])
            assert back == msg, "OpenSSL does not decrypt the ciphertext made here"
            rows.append(("enc_ours", idb, msg, d, pub, k, ct))
    text = "# SM2 oracle data (not published vectors; never a source of constants), made by tests/data/sm2_oracle.py with %s\n" % ossl(["version"]).decode().strip()
    text += "# columns: kind, id_hex, msg_hex, d_hex, pub_xy_hex, nonce_hex, output_hex\n"
    for kind, idb, msg, d, pub, k, out in rows:
        text += "\t".join([kind, idb.hex() or "-", msg.hex() or "-", b32(d).hex(), (b32(pub[0]) + b32(pub[1])).hex(), b32(k).hex() if k else "-", out.hex()]) + "\n"
    with open(os.path.join(HERE, "sm2_oracle.tsv"), "w", newline="\n") as f:
        f.write(text)
    print("wrote sm2_oracle.tsv with", len(rows), "rows", file=sys.stderr)


if __name__ == "__main__":
    main()
