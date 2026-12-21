#!/usr/bin/env python3
"""Oracle data for tests/gost3410.rs: GOST R 34.10 signatures computed with Python integers (not with the crate).

Usage: python tools/gost_oracle.py <directory holding rfc7836.txt and rfc4357.txt> > tests/data/gost3410_oracle.txt
       python tools/gost_oracle.py <directory> --small-subgroup > tests/data/gost3410_small_subgroup.txt
       python tools/gost_oracle.py <directory> --extra > tests/data/gost3410_extra_oracle.txt

The parameter sets are read from the served RFC text by the same parser as tools/gen_gost_constants.py; the point
arithmetic and the signature of RFC 7091 section 6.1 are written independently of the Rust code, and the inputs are
a fixed pseudorandom sequence (SHA-256 of a counter, Python's hashlib), so the file is reproducible. It is oracle data
for differential tests, never the source of a constant.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_gost_constants as g  # noqa: E402


def stream(tag: str, n: int) -> bytes:
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{tag}/{i}".encode()).digest()
        i += 1
    return out[:n]


def main() -> None:
    d = Path(sys.argv[1])
    tc26 = g.parse_tc26(d)
    cp = g.parse_cryptopro(d)
    sets = {
        "Test": cp["Test"],
        "Gc256A": tc26["id-tc26-gost-3410-2012-256-paramSetA"],
        "Gc256B": cp["CryptoPro-A-"],
        "Gc256C": cp["CryptoPro-B-"],
        "Gc256D": cp["CryptoPro-C-"],
        "Gc512A": tc26["id-tc26-gost-3410-12-512-paramSetA"],
        "Gc512B": tc26["id-tc26-gost-3410-12-512-paramSetB"],
        "Gc512C": tc26["id-tc26-gost-3410-2012-512-paramSetC"],
    }
    print("# set d(le hex) k(be hex) digest(le octets, hex) Qx(le hex) Qy(le hex) r(be hex) s(be hex)")
    for name, s in sets.items():
        p, a, q, x, y = s["p"], s["a"], s["q"], s["x"], s["y"]
        ln = 32 if p.bit_length() <= 256 else 64
        for case in range(6):
            tag = f"{name}/{case}"
            d_ = int.from_bytes(stream(tag + "/d", ln), "big") % (q - 1) + 1
            k = int.from_bytes(stream(tag + "/k", ln), "big") % (q - 1) + 1
            dig = stream(tag + "/h", ln)
            alpha = int.from_bytes(dig, "little")
            e = alpha % q or 1
            Q = g.ec_mul(d_, (x, y), a, p)
            C = g.ec_mul(k, (x, y), a, p)
            r = C[0] % q
            sg = (r * d_ + k * e) % q
            if r == 0 or sg == 0:
                continue
            print(
                name,
                d_.to_bytes(ln, "little").hex(),
                k.to_bytes(ln, "big").hex(),
                dig.hex(),
                Q[0].to_bytes(ln, "little").hex(),
                Q[1].to_bytes(ln, "little").hex(),
                r.to_bytes(ln, "big").hex(),
                sg.to_bytes(ln, "big").hex(),
            )


def agreement_and_zero_s() -> None:
    """Rows for tests/data/gost3410_extra_oracle.txt: `agree` (the shared point of RFC 9385 section 6, `(m/q) d Q`,
    as `x`, `y` little-endian) and `zero_s` (a digest for which `s = (r d + k e) mod q` is zero, which the standard
    says to refuse)."""
    d = Path(sys.argv[1])
    tc26 = g.parse_tc26(d)
    cp = g.parse_cryptopro(d)
    sets = {
        "Test": cp["Test"],
        "Gc256A": tc26["id-tc26-gost-3410-2012-256-paramSetA"],
        "Gc256B": cp["CryptoPro-A-"],
        "Gc512A": tc26["id-tc26-gost-3410-12-512-paramSetA"],
        "Gc512C": tc26["id-tc26-gost-3410-2012-512-paramSetC"],
    }
    print("# agree set d(le) Qpeer_x(le) Qpeer_y(le) shared_x(le) shared_y(le)")
    print("# zero_s set d(le) k(be) digest(le)")
    for name, s in sets.items():
        p, a, q, x, y = s["p"], s["a"], s["q"], s["x"], s["y"]
        m = s.get("m", q)
        h = m // q
        ln = 32 if p.bit_length() <= 256 else 64
        for case in range(3):
            tag = f"{name}/agree/{case}"
            d1 = int.from_bytes(stream(tag + "/d1", ln), "big") % (q - 1) + 1
            d2 = int.from_bytes(stream(tag + "/d2", ln), "big") % (q - 1) + 1
            Q2 = g.ec_mul(d2, (x, y), a, p)
            Z = g.ec_mul(h * d1, Q2, a, p)
            print("agree", name, d1.to_bytes(ln, "little").hex(), Q2[0].to_bytes(ln, "little").hex(),
                  Q2[1].to_bytes(ln, "little").hex(), Z[0].to_bytes(ln, "little").hex(), Z[1].to_bytes(ln, "little").hex())
        tag = f"{name}/zero_s"
        d_ = int.from_bytes(stream(tag + "/d", ln), "big") % (q - 1) + 1
        k = int.from_bytes(stream(tag + "/k", ln), "big") % (q - 1) + 1
        C = g.ec_mul(k, (x, y), a, p)
        r = C[0] % q
        e = (-r * d_ * pow(k, -1, q)) % q
        assert (r * d_ + k * e) % q == 0 and e != 0
        print("zero_s", name, d_.to_bytes(ln, "little").hex(), k.to_bytes(ln, "big").hex(), e.to_bytes(ln, "little").hex())


def sqrt_mod(n: int, p: int) -> int | None:
    """Square root modulo a prime p = 3 (mod 4), the shape of every set here (asserted)."""
    assert p % 4 == 3
    r = pow(n, (p + 1) // 4, p)
    return r if r * r % p == n % p else None


def small_subgroup() -> None:
    """Points on the curve outside the subgroup of order q, for the sets of cofactor 4: torsion points and a
    point of the full group. Each must be refused as a public key."""
    d = Path(sys.argv[1])
    tc26 = g.parse_tc26(d)
    sets = {
        "Gc256A": tc26["id-tc26-gost-3410-2012-256-paramSetA"],
        "Gc512C": tc26["id-tc26-gost-3410-2012-512-paramSetC"],
    }
    print("# set kind Qx(le hex) Qy(le hex): points of the curve that are not in the subgroup of order q")
    for name, s in sets.items():
        p, a, b, q = s["p"], s["a"], s["b"], s["q"]
        ln = 32 if p.bit_length() <= 256 else 64
        found = 0
        x = int.from_bytes(stream(name + "/x", ln), "big") % p
        while found < 3:
            x = (x + 1) % p
            y = sqrt_mod((x**3 + a * x + b) % p, p)
            if y is None:
                continue
            R = (x, y)
            if g.ec_mul(q, R, a, p) is None:
                continue  # in the subgroup
            T = g.ec_mul(q, R, a, p)  # a torsion point of order 2 or 4
            for kind, pt in (("full", R), ("torsion", T)):
                print(name, kind, pt[0].to_bytes(ln, "little").hex(), pt[1].to_bytes(ln, "little").hex())
            found += 1


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[2] == "--small-subgroup":
        small_subgroup()
    elif len(sys.argv) > 2 and sys.argv[2] == "--extra":
        agreement_and_zero_s()
    else:
        main()
