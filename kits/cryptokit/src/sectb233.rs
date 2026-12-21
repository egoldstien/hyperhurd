//! NIST B-233 (sect233r1): key generation from caller-supplied octets, full public-key validation and ECDH over GF(2^233).
//!
//! The pseudorandom curve of NIST SP 800-186 section 3.3.2.2 (deprecated there, section 3.3): `y^2 + x y = x^3 + x^2 + b` with `a = 1`,
//! `h = 2`, `m = 233`, polynomial basis, `f(z) = z^233 + z^74 + 1`. The hex strings below are the
//! order, `b`, `Gx` and `Gy` of that section (polynomial basis), left-padded with zeros to 4 limbs. The arithmetic is
//! `crate::gf2m`. ECDSA over this curve is in [`crate::ecdsa::sectb233`]. The FIPS mode of this crate refuses the curve: it has no
//! self-test (`docs/notes/ec-binary.md`).

use crate::gf2m::{BinCurve, binary_curve_api};

pub(crate) const CURVE: BinCurve<4> = BinCurve::new(
    233,
    &[74],
    1,
    "00000066647ede6c332c7f8c0923bb58213b333b20e9ce4281fe115f7d8f90ad",
    "000001000000000000000000000000000013e974e72f8a6922031d2603cfe0d7",
    "000000fac9dfcbac8313bb2139f1bb755fef65bc391f8b36f8f8eb7371fd558b",
    "000001006a08a41903350678e58528bebf8a0beff867a7ca36716f7e01f81052",
);

binary_curve_api!(4, 30, 30, "B-233", 0x01, SectB233, 2);
