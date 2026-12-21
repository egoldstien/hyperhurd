//! NIST B-571 (sect571r1): key generation from caller-supplied octets, full public-key validation and ECDH over GF(2^571).
//!
//! The pseudorandom curve of NIST SP 800-186 section 3.3.2.5 (deprecated there, section 3.3): `y^2 + x y = x^3 + x^2 + b` with `a = 1`,
//! `h = 2`, `m = 571`, polynomial basis, `f(z) = z^571 + z^10 + z^5 + z^2 + 1`. The hex strings below are the
//! order, `b`, `Gx` and `Gy` of that section (polynomial basis), left-padded with zeros to 9 limbs. The arithmetic is
//! `crate::gf2m`. ECDSA over this curve is in [`crate::ecdsa::sectb571`]. The FIPS mode of this crate refuses the curve: it has no
//! self-test (`docs/notes/ec-binary.md`).

use crate::gf2m::{BinCurve, binary_curve_api};

pub(crate) const CURVE: BinCurve<9> = BinCurve::new(
    571,
    &[10, 5, 2],
    1,
    "02f40e7e2221f295de297117b7f3d62f5c6a97ffcb8ceff1cd6ba8ce4a9a18ad84ffabbd8efa59332be7ad6756a66e294afd185a78ff12aa520e4de739baca0c7ffeff7f2955727a",
    "03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe661ce18ff55987308059b186823851ec7dd9ca1161de93d5174d66e8382e9bb2fe84e47",
    "0303001d34b856296c16c0d40d3cd7750a93d1d2955fa80aa5f40fc8db7b2abdbde53950f4c0d293cdd711a35b67fb1499ae60038614f1394abfa3b4c850d927e1e7769c8eec2d19",
    "037bf27342da639b6dccfffeb73d69d78c6c27a6009cbbca1980f8533921e8a684423e43bab08a576291af8f461bb2a8b3531d2f0485c19b16e2f1516e23dd3c1a4827af1b8ac15b",
);

binary_curve_api!(9, 72, 72, "B-571", 0x03, SectB571, 2);
