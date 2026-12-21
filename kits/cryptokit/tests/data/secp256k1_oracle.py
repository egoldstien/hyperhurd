#!/usr/bin/env python3
"""ORACLE for secp256k1 (tests/ec_curves.rs, tests/data/secp256k1_oracle.tsv). Not a source of constants.

Group law on Python integers, written from the definition of a short Weierstrass curve. The domain parameters are the
ones `secp256k1_derive_g.py` derives from RFC 9380 section 8.7 (p, y^2 = x^3 + 7), RFC 9591 section 6.5 (n) and
RFC 9591 appendix E.5 (G, from five scalar/point pairs). Scalars are fixed or taken from SHA-512 of a label.
Run: python -I secp256k1_oracle.py > secp256k1_oracle.tsv
"""
import hashlib

p = 2**256 - 2**32 - 977
n = int("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
G = (0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
     0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)

def add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0]:
        if (P[1] + Q[1]) % p == 0:
            return None
        l = 3 * P[0] * P[0] * pow(2 * P[1], -1, p) % p
    else:
        l = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
    x = (l * l - P[0] - Q[0]) % p
    return (x, (l * (P[0] - x) - P[1]) % p)

def mul(k, P):
    R = None
    while k:
        if k & 1:
            R = add(R, P)
        P = add(P, P)
        k >>= 1
    return R

def b32(v):
    return v.to_bytes(32, "big")

def sec1(P):
    return b"\x04" + b32(P[0]) + b32(P[1])

def comp(P):
    return bytes([2 + (P[1] & 1)]) + b32(P[0])

def scalar(tag):
    x = int.from_bytes(hashlib.sha512(f"secp256k1/{tag}".encode()).digest(), "big")
    return x % (n - 1) + 1

print("# Computed with Python integers (an independent implementation of the group law, tests/data/secp256k1_oracle.py) from the")
print("# secp256k1 parameters of tests/data/secp256k1_derive_g.py (RFC 9380 8.7, RFC 9591 6.5 and E.5). Nothing here was produced by cryptokit.")
print("# columns as in ec_curves_oracle.tsv")
print("\t".join(["param", "secp256k1", b32(p).hex(), b32(n).hex(), b32(G[0]).hex(), b32(G[1]).hex(), ""]))
ks = [1, 2, 3, 4, 5, 15, 16, 255, 256, 2**128, 2**255, n - 1, n - 2, n - 3] + [scalar(f"k{i}") for i in range(14)]
for k in ks:
    P = mul(k, G)
    print("\t".join(["mul", "secp256k1", b32(k).hex(), sec1(P).hex(), comp(P).hex(), "", ""]))
for i in range(35):
    d, e = scalar(f"da{i}"), scalar(f"db{i}")
    Q = mul(e, G)
    Z = mul(d, Q)
    print("\t".join(["ecdh", "secp256k1", b32(d).hex(), sec1(Q).hex(), b32(Z[0]).hex(), "", ""]))
for i in range(35):
    d, k = scalar(f"sd{i}"), scalar(f"sk{i}")
    digest = hashlib.sha256(f"secp256k1 sig {i}".encode()).digest()
    e = int.from_bytes(digest, "big") % n
    R = mul(k, G)
    r = R[0] % n
    s = pow(k, -1, n) * (e + r * d) % n
    print("\t".join(["sig", "secp256k1", b32(d).hex(), b32(k).hex(), digest.hex(), (b32(r) + b32(s)).hex(), ""]))
