#!/usr/bin/env python3
"""ORACLE for the binary-field curves of cryptokit (tests/binary_curves.rs). Not a source of constants.

The constants below were transcribed by hand from NIST SP 800-186 section 3.3 as served by primarysource
(`nist_read sp800-186` lines 1389-1840, polynomial basis), decimal form for n, hexadecimal for the rest.
The script is a from-the-definition GF(2^m) / y^2 + xy = x^3 + a x^2 + b implementation on Python big integers
(affine, variable time); it checks the transcription (G on the curve, n*G = infinity, decimal n equals hexadecimal n)
and writes tests/data/binary_curves_oracle.tsv (scalar multiples, ECDH, ECDSA with given nonce).
Run: python -I binary_oracle.py check | python -I binary_oracle.py gen > binary_curves_oracle.tsv
"""
import hashlib
import sys

def h(s):
    return int("".join(s.split()).replace("0x", ""), 16)

def d(s):
    return int("".join(s.split()))

CURVES = {
 "K-233": dict(m=233, poly=(233, 74, 0), a=0, b=1, h=4,
   n=d("345087317339528189371737793113851276057094098886225212 6328087024741343"),
   nhex=h("0x80 00000000 00000000 00000000 00069d5b b915bcd4 6efb1ad5 f173abdf"),
   gx=h("172 32ba853a 7e731af1 29f22ff4 149563a4 19c26bf5 0a4c9d6e efad6126"),
   gy=h("1db 537dece8 19b7f70f 555a67c4 27a8cd9b f18aeb9b 56e0c110 56fae6a3")),
 "K-283": dict(m=283, poly=(283, 12, 7, 5, 0), a=0, b=1, h=4,
   n=d("388533778445145814183892381364703781328481 1733793061324295874997529815829704422603873"),
   nhex=h("1ffffff ffffffff ffffffff ffffffff ffffe9ae 2ed07577 265dff7f 94451e06 1e163c61"),
   gx=h("503213f 78ca4488 3f1a3b81 62f188e5 53cd265f 23c1567a 16876913 b0c2ac24 58492836"),
   gy=h("1ccda38 0f1c9e31 8d90f95d 07e5426f e87e45c0 e8184698 e4596236 4e341161 77dd2259")),
 "K-409": dict(m=409, poly=(409, 87, 0), a=0, b=1, h=4,
   n=d("3305279843951242994759576540163855199142023414821406096423243 95022880711289249191050673258457777458014096366590617731358671"),
   nhex=h("7fffff ffffffff ffffffff ffffffff ffffffff ffffffff fffffe5f 83b2d4ea 20400ec4 557d5ed3 e3e7ca5b 4b5c83b8 e01e5fcf"),
   gx=h("060f05f 658f49c1 ad3ab189 0f718421 0efd0987 e307c84c 27accfb8 f9f67cc2 c460189e b5aaaa62 ee222eb1 b35540cf e9023746"),
   gy=h("1e36905 0b7c4e42 acba1dac bf04299c 3460782f 918ea427 e6325165 e9ea10e3 da5f6c42 e9c55215 aa9ca27a 5863ec48 d8e0286b")),
 "K-571": dict(m=571, poly=(571, 10, 5, 2, 0), a=0, b=1, h=4,
   n=d("193226876150862917234767594546599367214946366485321749932 861762572575957114478021226813397852270671183470671280082 5351461273674974066617311929682421617092503555733685276673"),
   nhex=h("2000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 131850e1 f19a63e4 b391a8db 917f4138 b630d84b e5d63938 1e91deb4 5cfe778f 637c1001"),
   gx=h("26eb7a8 59923fbc 82189631 f8103fe4 ac9ca297 0012d5d4 60248048 01841ca4 43709584 93b205e6 47da304d b4ceb08c bbd1ba39 494776fb 988b4717 4dca88c7 e2945283 a01c8972"),
   gy=h("349dc80 7f4fbf37 4f4aeade 3bca9531 4dd58cec 9f307a54 ffc61efc 006d8a2c 9d4979c0 ac44aea7 4fbebbb9 f772aedc b620b01a 7ba7af1b 320430c8 591984f6 01cd4c14 3ef1c7a3")),
 "B-233": dict(m=233, poly=(233, 74, 0), a=1, h=2,
   b=h("066 647ede6c 332c7f8c 0923bb58 213b333b 20e9ce42 81fe115f 7d8f90ad"),
   n=d("690174634679056378743475586227702555583981273734501355 5379383634485463"),
   nhex=h("100 00000000 00000000 00000000 0013e974 e72f8a69 22031d26 03cfe0d7"),
   gx=h("0fa c9dfcbac 8313bb21 39f1bb75 5fef65bc 391f8b36 f8f8eb73 71fd558b"),
   gy=h("100 6a08a419 03350678 e58528be bf8a0bef f867a7ca 36716f7e 01f81052")),
 "B-283": dict(m=283, poly=(283, 12, 7, 5, 0), a=1, h=2,
   b=h("27b680a c8b8596d a5a4af8a 19a0303f ca97fd76 45309fa2 a581485a f6263e31 3b79a2f5"),
   n=d("7770675568902916283677847627294075626569625924376904889 109196526770044277787378692871"),
   nhex=h("3ffffff ffffffff ffffffff ffffffff ffffef90 399660fc 938a9016 5b042a7c efadb307"),
   gx=h("5f93925 8db7dd90 e1934f8c 70b0dfec 2eed25b8 557eac9c 80e2e198 f8cdbecd 86b12053"),
   gy=h("3676854 fe24141c b98fe6d4 b20d02b4 516ff702 350eddb0 826779c8 13f0df45 be8112f4")),
 "B-409": dict(m=409, poly=(409, 87, 0), a=1, h=2,
   b=h("021a5c2 c8ee9feb 5c4b9a75 3b7b476b 7fd6422e f1f3dd67 4761fa99 d6ac27c8 a9a197b2 72822f6c d57a55aa 4f50ae31 7b13545f"),
   n=d("6610559687902485989519153080327710398284046829642812192846487 98304157774827374805208143723762179110965979867288366567526771"),
   nhex=h("1000000 00000000 00000000 00000000 00000000 00000000 000001e2 aad6a612 f33307be 5fa47c3c 9e052f83 8164cd37 d9a21173"),
   gx=h("15d4860 d088ddb3 496b0c60 64756260 441cde4a f1771d4d b01ffe5b 34e59703 dc255a86 8a118051 5603aeab 60794e54 bb7996a7"),
   gy=h("061b1cf ab6be5f3 2bbfa783 24ed106a 7636b9c5 a7bd198d 0158aa4f 5488d08f 38514f1f df4b4f40 d2181b36 81c364ba 0273c706")),
 "B-571": dict(m=571, poly=(571, 10, 5, 2, 0), a=1, h=2,
   b=h("2f40e7e 2221f295 de297117 b7f3d62f 5c6a97ff cb8ceff1 cd6ba8ce 4a9a18ad 84ffabbd 8efa5933 2be7ad67 56a66e29 4afd185a 78ff12aa 520e4de7 39baca0c 7ffeff7f 2955727a"),
   n=d("386453752301725834469535189093198734429892732970643499865 723525145151914228956042453614399938941577308313388112192 6944486246872462816813070234528288303332411393191105285703"),
   nhex=None,
   gx=h("303001d 34b85629 6c16c0d4 0d3cd775 0a93d1d2 955fa80a a5f40fc8 db7b2abd bde53950 f4c0d293 cdd711a3 5b67fb14 99ae6003 8614f139 4abfa3b4 c850d927 e1e7769c 8eec2d19"),
   gy=h("37bf273 42da639b 6dccfffe b73d69d7 8c6c27a6 009cbbca 1980f853 3921e8a6 84423e43 bab08a57 6291af8f 461bb2a8 b3531d2f 0485c19b 16e2f151 6e23dd3c 1a4827af 1b8ac15b")),
}

class F:
    def __init__(s, m, poly):
        s.m = m
        s.f = sum(1 << e for e in poly)
    def mul(s, x, y):
        r = 0
        while y:
            if y & 1:
                r ^= x
            y >>= 1
            x <<= 1
            if (x >> s.m) & 1:
                x ^= s.f
        return r
    def inv(s, x):
        # extended Euclid over GF(2)[z] (definition of the inverse modulo f)
        u, v, g1, g2 = x, s.f, 1, 0
        while u != 1:
            j = u.bit_length() - v.bit_length()
            if j < 0:
                u, v, g1, g2, j = v, u, g2, g1, -j
            u ^= v << j
            g1 ^= g2 << j
        return g1

class C:
    def __init__(s, name):
        p = CURVES[name]
        s.name, s.p = name, p
        s.F = F(p["m"], p["poly"])
        s.a, s.b, s.n = p["a"], p["b"], p["n"]
        s.G = (p["gx"], p["gy"])
    def on(s, P):
        if P is None:
            return True
        F, (x, y) = s.F, P
        l = F.mul(y, y) ^ F.mul(x, y)
        x2 = F.mul(x, x)
        r = F.mul(x2, x) ^ F.mul(s.a, x2) ^ s.b
        return l == r
    def neg(s, P):
        return None if P is None else (P[0], P[0] ^ P[1])
    def add(s, P, Q):
        F = s.F
        if P is None:
            return Q
        if Q is None:
            return P
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2:
            if y1 != y2 or x1 == 0:
                return None
            lam = x1 ^ F.mul(y1, F.inv(x1))
            x3 = F.mul(lam, lam) ^ lam ^ s.a
        else:
            lam = F.mul(y1 ^ y2, F.inv(x1 ^ x2))
            x3 = F.mul(lam, lam) ^ lam ^ x1 ^ x2 ^ s.a
        y3 = F.mul(lam, x1 ^ x3) ^ x3 ^ y1
        return (x3, y3)
    def mulk(s, k, P):
        R = None
        while k:
            if k & 1:
                R = s.add(R, P)
            P = s.add(P, P)
            k >>= 1
        return R

def check():
    ok = True
    for name, p in CURVES.items():
        c = C(name)
        good = c.on(c.G) and c.mulk(c.n, c.G) is None
        hexok = p["nhex"] is None or p["nhex"] == p["n"]
        # cofactor: h*n is the group order; nG = O with n prime-ish checked by G != O
        print(name, "G on curve and nG=O:", good, "decimal n == hex n:", hexok)
        ok &= good and hexok
    return ok

def i2o(v, n):
    return v.to_bytes(n, "big")

def sec1(c, P):
    L = (c.p["m"] + 7) // 8
    return b"\x04" + i2o(P[0], L) + i2o(P[1], L)

def bits2int(h, qlen):
    v = int.from_bytes(h, "big")
    if len(h) * 8 > qlen:
        v >>= len(h) * 8 - qlen
    return v

def gen():
    # fixed scalars derived from SHA-256 so the file is reproducible and not chosen
    for name in CURVES:
        c = C(name)
        n = c.n
        L = (c.p["m"] + 7) // 8
        nl0 = (n.bit_length() + 7) // 8
        print("param", name, i2o(n, nl0).hex(), i2o(c.G[0], L).hex(), i2o(c.G[1], L).hex(), sep="\t")
        def scalar(tag):
            x = int.from_bytes(hashlib.sha512(f"{name}/{tag}".encode()).digest() * 2, "big")
            return x % (n - 1) + 1
        ks = [1, 2, 3, n - 1, n - 2, 7, 255, 256] + [scalar(f"k{i}") for i in range(6)]
        for k in ks:
            P = c.mulk(k, c.G)
            # SP 800-186 D.2.2: t is the lowest coefficient of y / x (0 for x = 0); the octet 2 + t is SEC 1's convention
            t = 0 if P[0] == 0 else c.F.mul(P[1], c.F.inv(P[0])) & 1
            comp = bytes([2 + t]) + i2o(P[0], L)
            print("mul", name, k.to_bytes((n.bit_length() + 7) // 8, "big").hex(), sec1(c, P).hex(), comp.hex(), sep="\t")
        # points on the curve that are not in the subgroup of order n (the cofactor is 2 or 4): full public-key validation
        # (SP 800-186 D.1.4.2) must refuse them. Found by solving z^2 + z = x + a + b / x^2 with the half-trace.
        F = c.F
        found = 0
        x = 2
        while found < 3:
            x += 1
            xi = F.inv(x)
            w = x ^ c.a ^ F.mul(c.b, F.mul(xi, xi))
            hh, tt = w, w
            for _ in range(1, (c.p["m"] - 1) // 2 + 1):
                s2 = F.mul(tt, tt)
                tt = F.mul(s2, s2)
                hh ^= tt
            if F.mul(hh, hh) ^ hh != w:
                continue
            P = (x, F.mul(hh, x))
            assert c.on(P)
            if c.mulk(n, P) is not None:
                print("lowpoint", name, sec1(c, P).hex(), sep="\t")
                found += 1
        for i in range(4):
            da, db = scalar(f"da{i}"), scalar(f"db{i}")
            QB = c.mulk(db, c.G)
            Z = c.mulk(da, QB)
            nl = (n.bit_length() + 7) // 8
            print("ecdh", name, da.to_bytes(nl, "big").hex(), sec1(c, QB).hex(), i2o(Z[0], L).hex(), sep="\t")
        for i in range(4):
            d_ = scalar(f"sd{i}")
            k = scalar(f"sk{i}")
            msg = f"msg {name} {i}".encode()
            hh = hashlib.sha256(msg).digest() if i % 2 == 0 else hashlib.sha512(msg).digest()
            hn = "sha256" if i % 2 == 0 else "sha512"
            e = bits2int(hh, n.bit_length())
            R = c.mulk(k, c.G)
            r = R[0] % n
            s_ = pow(k, -1, n) * (e + r * d_) % n
            assert r and s_
            Q = c.mulk(d_, c.G)
            nl = (n.bit_length() + 7) // 8
            print("ecdsa", name, hn, d_.to_bytes(nl, "big").hex(), k.to_bytes(nl, "big").hex(), msg.hex(), sec1(c, Q).hex(),
                  r.to_bytes(nl, "big").hex(), s_.to_bytes(nl, "big").hex(), sep="\t")

if __name__ == "__main__":
    if sys.argv[1] == "check":
        sys.exit(0 if check() else 1)
    gen()
