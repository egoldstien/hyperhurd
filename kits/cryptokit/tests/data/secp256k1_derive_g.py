#!/usr/bin/env python3
"""Derives the secp256k1 base point G from served text only; prints it and the checks.

Inputs (all from RFCs as served by primarysource, D:/reference/rfc/mirror/rfc):
  p        RFC 9380 section 8.7: 2^256 - 2^32 - 2^9 - 2^8 - 2^7 - 2^6 - 2^4 - 1, curve y^2 = x^3 + 7
  n        RFC 9591 section 6.5, Order(): 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
  pairs    RFC 9591 appendix E.5 (FROST(secp256k1, SHA-256)): (secret scalar, compressed point) with point = scalar * G:
           group_secret_key / group_public_key, and four hiding/binding nonce / nonce commitment pairs.
G = s^-1 * (s G) mod n for every pair; the pairs must all agree. The sixth source is the hash-free fact that
[n]G is the identity and G has order n. This is a derivation, not a copy: SEC 2 is not served.
Run: python -I secp256k1_derive_g.py
"""
p = 2**256 - 2**32 - 2**9 - 2**8 - 2**7 - 2**6 - 2**4 - 1
n = int("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
B = 7

PAIRS = [
    ("0d004150d27c3bf2a42f312683d35fac7394b1e9e318249c1bfe7f0795a83114",
     "02f37c34b66ced1fb51c34a90bdae006901f10625cc06c4f64663b0eae87d87b4f"),
    ("841d3a6450d7580b4da83c8e618414d0f024391f2aeb511d7579224420aa81f0",
     "03c699af97d26bb4d3f05232ec5e1938c12f1e6ae97643c8f8f11c9820303f1904"),
    ("8d2624f532af631377f33cf44b5ac5f849067cae2eacb88680a31e77c79b5a80",
     "02fa2aaccd51b948c9dc1a325d77226e98a5a3fe65fe9ba213761a60123040a45e"),
    ("2b19b13f193f4ce83a399362a90cdc1e0ddcd83e57089a7af0bdca71d47869b2",
     "03077507ba327fc074d2793955ef3410ee3f03b82b4cdc2370f71d865beb926ef6"),
    ("7a443bde83dc63ef52dda354005225ba0e553243402a4705ce28ffaafe0f5b98",
     "02ad53031ddfbbacfc5fbda3d3b0c2445c8e3e99cbc4ca2db2aa283fa68525b135"),
]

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

def decompress(b):
    x = int(b[2:], 16)
    y = pow((x**3 + B) % p, (p + 1) // 4, p)
    assert y * y % p == (x**3 + B) % p
    if (y & 1) != int(b[:2], 16) - 2:
        y = p - y
    return (x, y)

def is_probable_prime(m):
    import random
    d, s = m - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, m)
        if x in (1, m - 1):
            continue
        for _ in range(s - 1):
            x = x * x % m
            if x == m - 1:
                break
        else:
            return False
    return True

assert is_probable_prime(p) and is_probable_prime(n)
gs = []
for s, pub in PAIRS:
    s = int(s, 16)
    gs.append(mul(pow(s, -1, n), decompress(pub)))
assert all(g == gs[0] for g in gs), gs
G = gs[0]
assert G[1] ** 2 % p == (G[0] ** 3 + B) % p
assert mul(n, G) is None
assert mul(n - 1, G) == (G[0], p - G[1])
print("p  =", "%064x" % p)
print("n  =", "%064x" % n)
print("Gx =", "%064x" % G[0])
print("Gy =", "%064x" % G[1])
print("pairs agreeing:", len(gs))
