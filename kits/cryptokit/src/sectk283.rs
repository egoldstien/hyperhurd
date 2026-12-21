//! NIST K-283 (sect283k1): key generation from caller-supplied octets, full public-key validation and ECDH over GF(2^283).
//!
//! The Koblitz curve of NIST SP 800-186 section 3.3.1.3 (deprecated there, section 3.3): `y^2 + x y = x^3 + b` with `a = 0`,
//! `h = 4`, `m = 283`, polynomial basis, `f(z) = z^283 + z^12 + z^7 + z^5 + 1`. The hex strings below are the
//! order, `b`, `Gx` and `Gy` of that section (polynomial basis), left-padded with zeros to 5 limbs. The arithmetic is
//! `crate::gf2m`. ECDSA over this curve is in [`crate::ecdsa::sectk283`]. The FIPS mode of this crate refuses the curve: it has no
//! self-test (`docs/notes/ec-binary.md`).

use crate::gf2m::{BinCurve, binary_curve_api};

pub(crate) const CURVE: BinCurve<5> = BinCurve::new(
    283,
    &[12, 7, 5],
    0,
    "00000000000000000000000000000000000000000000000000000000000000000000000000000001",
    "0000000001ffffffffffffffffffffffffffffffffffe9ae2ed07577265dff7f94451e061e163c61",
    "000000000503213f78ca44883f1a3b8162f188e553cd265f23c1567a16876913b0c2ac2458492836",
    "0000000001ccda380f1c9e318d90f95d07e5426fe87e45c0e8184698e45962364e34116177dd2259",
);

binary_curve_api!(5, 36, 36, "K-283", 0x01, SectK283, 4);
