//! NIST K-233 (sect233k1): key generation from caller-supplied octets, full public-key validation and ECDH over GF(2^233).
//!
//! The Koblitz curve of NIST SP 800-186 section 3.3.1.2 (deprecated there, section 3.3): `y^2 + x y = x^3 + b` with `a = 0`,
//! `h = 4`, `m = 233`, polynomial basis, `f(z) = z^233 + z^74 + 1`. The hex strings below are the
//! order, `b`, `Gx` and `Gy` of that section (polynomial basis), left-padded with zeros to 4 limbs. The arithmetic is
//! `crate::gf2m`. ECDSA over this curve is in [`crate::ecdsa::sectk233`]. The FIPS mode of this crate refuses the curve: it has no
//! self-test (`docs/notes/ec-binary.md`).

use crate::gf2m::{BinCurve, binary_curve_api};

pub(crate) const CURVE: BinCurve<4> = BinCurve::new(
    233,
    &[74],
    0,
    "0000000000000000000000000000000000000000000000000000000000000001",
    "0000008000000000000000000000000000069d5bb915bcd46efb1ad5f173abdf",
    "0000017232ba853a7e731af129f22ff4149563a419c26bf50a4c9d6eefad6126",
    "000001db537dece819b7f70f555a67c427a8cd9bf18aeb9b56e0c11056fae6a3",
);

binary_curve_api!(4, 29, 30, "K-233", 0xff, SectK233, 4);
